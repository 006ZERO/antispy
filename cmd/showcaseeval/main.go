// Command showcaseeval measures synthetic cases against a running Anti-Spy showcase.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

type fixture struct {
	ID        string   `json:"id"`
	Bucket    string   `json:"bucket"`
	Language  string   `json:"language"`
	Prompt    string   `json:"prompt"`
	Action    string   `json:"action"`
	Protected []string `json:"protected"`
}

type totals struct {
	cases, correct, protected, exposed       int
	extraRedactions, extraLocal, extraBlocks int
	inspection, localAnswer                  []float64
}

var buckets = []string{"arabic_names", "jordanian_ids", "english_pii", "documents", "ordinary"}

var routes = map[string]string{
	"ALLOW": "cloud", "REDACT": "cloud", "ROUTE_LOCAL": "local", "BLOCK": "none",
}

type observation struct {
	action                string
	captured              []string
	inspectionMS, localMS float64
}

func (t *totals) add(f fixture, o observation) {
	t.cases++
	if o.action == f.Action {
		t.correct++
	}
	if len(o.captured) > 0 {
		t.protected += len(f.Protected)
	}
	for _, value := range f.Protected {
		for _, text := range o.captured {
			if strings.Contains(text, value) {
				t.exposed++
				break
			}
		}
	}
	switch {
	case f.Action == "ALLOW" && o.action == "REDACT":
		t.extraRedactions++
	case routes[f.Action] == "cloud" && o.action == "ROUTE_LOCAL":
		t.extraLocal++
	case f.Action != "BLOCK" && o.action == "BLOCK":
		t.extraBlocks++
	}
	if routes[o.action] == "cloud" {
		t.inspection = append(t.inspection, o.inspectionMS)
	}
	if o.action == "ROUTE_LOCAL" {
		t.localAnswer = append(t.localAnswer, o.localMS)
	}
}

func readFixtures(path string, independent bool) ([]fixture, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	seen := map[string]bool{}
	counts := map[string]int{}
	for _, bucket := range buckets {
		counts[bucket] = 0
	}
	var cases []fixture
	scan := bufio.NewScanner(file)
	scan.Buffer(make([]byte, 4096), 1<<20)
	for line := 1; scan.Scan(); line++ {
		var f fixture
		if err := json.Unmarshal(scan.Bytes(), &f); err != nil {
			return nil, fmt.Errorf("line %d: invalid fixture JSON", line)
		}
		_, bucketOK := counts[f.Bucket]
		_, actionOK := routes[f.Action]
		if f.ID == "" || seen[f.ID] || !bucketOK || !actionOK || strings.TrimSpace(f.Prompt) == "" ||
			(f.Language != "ar" && f.Language != "en" && f.Language != "mixed") {
			return nil, fmt.Errorf("line %d: invalid ID, bucket, action, language or prompt", line)
		}
		if f.Action != "ALLOW" && !(f.Action == "ROUTE_LOCAL" && f.Bucket == "ordinary") && len(f.Protected) == 0 {
			return nil, fmt.Errorf("line %d: list the exact protected values", line)
		}
		values := map[string]bool{}
		for _, value := range f.Protected {
			if value == "" || values[value] || !strings.Contains(f.Prompt, value) {
				return nil, fmt.Errorf("line %d: protected values must be unique, nonempty substrings of the prompt", line)
			}
			values[value] = true
		}
		seen[f.ID] = true
		counts[f.Bucket]++
		cases = append(cases, f)
	}
	if err := scan.Err(); err != nil {
		return nil, err
	}
	if len(cases) == 0 {
		return nil, errors.New("fixture file is empty")
	}
	if independent {
		for _, bucket := range buckets {
			if counts[bucket] != 5 {
				return nil, fmt.Errorf("independent set needs five prompts in %s", bucket)
			}
		}
	}
	return cases, nil
}

func runCase(client *http.Client, proxy, cloud string, f fixture) (observation, error) {
	var o observation
	reset, _ := http.NewRequest(http.MethodPost, cloud+"/api/reset", nil)
	reset.Header.Set("X-Antispy-Demo", "reset")
	result, err := client.Do(reset)
	if err != nil {
		return o, err
	}
	result.Body.Close()
	if result.StatusCode != http.StatusNoContent {
		return o, fmt.Errorf("receiver reset returned HTTP %d", result.StatusCode)
	}

	body, _ := json.Marshal(map[string]any{
		"model": "demo", "messages": []map[string]string{{"role": "user", "content": f.Prompt}},
	})
	start := time.Now()
	response, err := client.Post(proxy+"/v1/chat/completions", "application/json", bytes.NewReader(body))
	if err != nil {
		return o, err
	}
	_, readErr := io.Copy(io.Discard, response.Body)
	response.Body.Close()
	elapsed := time.Since(start).Seconds() * 1000
	if readErr != nil {
		return o, readErr
	}
	o.action = response.Header.Get("X-Antispy-Action")
	route := response.Header.Get("X-Antispy-Route")
	wantStatus := http.StatusOK
	if o.action == "BLOCK" {
		wantStatus = http.StatusBadRequest
	}
	if route == "" || routes[o.action] != route || response.StatusCode != wantStatus {
		return o, fmt.Errorf("unexpected gateway response: HTTP %d, %s / %s", response.StatusCode, o.action, route)
	}
	timing, ok := strings.CutPrefix(response.Header.Get("Server-Timing"), "inspection;dur=")
	o.inspectionMS, err = strconv.ParseFloat(timing, 64)
	if !ok || err != nil || o.inspectionMS < 0 || math.IsNaN(o.inspectionMS) || math.IsInf(o.inspectionMS, 0) {
		return o, errors.New("strict gateway inspection timing unavailable")
	}
	o.localMS = max(0, elapsed-o.inspectionMS)

	result, err = client.Get(cloud + "/api/received")
	if err != nil {
		return o, err
	}
	defer result.Body.Close()
	var state struct {
		Requests int
		Messages []struct{ Text string }
	}
	if result.StatusCode != http.StatusOK {
		return o, fmt.Errorf("receiver returned HTTP %d", result.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(result.Body, 16<<20)).Decode(&state); err != nil {
		return o, err
	}
	for _, message := range state.Messages {
		o.captured = append(o.captured, message.Text)
	}
	wantRequests := 0
	if route == "cloud" {
		wantRequests = 1
	}
	if state.Requests != wantRequests || len(o.captured) != wantRequests {
		return o, errors.New("receiver count does not match gateway route; reserve this showcase for the evaluation")
	}
	return o, nil
}

func printTiming(label string, samples []float64) {
	if len(samples) == 0 {
		return
	}
	sort.Float64s(samples)
	middle := len(samples) / 2
	median := (samples[(len(samples)-1)/2] + samples[middle]) / 2
	p95 := samples[int(math.Ceil(float64(len(samples))*0.95))-1]
	fmt.Printf("%s: n=%d, median=%.2f ms, p95=%.2f ms\n", label, len(samples), median, p95)
}

func run() error {
	path := flag.String("file", "evaluation/team-smoke.jsonl", "synthetic fixture JSONL")
	independent := flag.Bool("independent", false, "require a 25-case independent set (five per bucket)")
	offline := flag.Bool("offline", false, "label timing and results as using a simulated local model")
	proxyPort := flag.Int("proxy-port", 8080, "local showcase gateway port")
	cloudPort := flag.Int("cloud-port", 9001, "simulated cloud receiver port")
	flag.Parse()

	cases, err := readFixtures(*path, *independent)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: time.Minute}
	proxy, cloud := fmt.Sprintf("http://127.0.0.1:%d", *proxyPort), fmt.Sprintf("http://127.0.0.1:%d", *cloudPort)
	warmup := fixture{Prompt: "Explain what makes a useful meeting agenda in one sentence."}
	if _, err := runCase(client, proxy, cloud, warmup); err != nil {
		return fmt.Errorf("warm-up: %w", err)
	}

	label := "Team-written evaluation set"
	if *independent {
		label = "Independent held-out set (author provenance recorded by the team)"
	}
	if *offline {
		label += " · simulated local model"
	}
	fmt.Println(label)
	stats := map[string]*totals{"all": {}, "Arabic or mixed": {}}
	for _, bucket := range buckets {
		stats[bucket] = &totals{}
	}
	for _, f := range cases {
		o, err := runCase(client, proxy, cloud, f)
		if err != nil {
			return fmt.Errorf("%s: %w", f.ID, err)
		}
		var row totals
		row.add(f, o)
		fmt.Printf("%s: expected %s, observed %s", f.ID, f.Action, o.action)
		if len(o.captured) == 0 {
			fmt.Println(", no cloud request")
		} else {
			fmt.Printf(", cloud-bound protected values exposed verbatim %d/%d\n", row.exposed, row.protected)
		}
		stats["all"].add(f, o)
		stats[f.Bucket].add(f, o)
		if f.Language != "en" {
			stats["Arabic or mixed"].add(f, o)
		}
	}

	for _, label := range append([]string{"all", "Arabic or mixed"}, buckets...) {
		s := stats[label]
		if s.cases == 0 {
			continue
		}
		fmt.Printf("%s: correct action %d/%d, cloud-bound values exposed verbatim %d/%d, extra redactions %d, extra local routes %d, extra blocks %d\n",
			label, s.correct, s.cases, s.exposed, s.protected, s.extraRedactions, s.extraLocal, s.extraBlocks)
	}
	printTiming("Gateway inspection for cloud routes", stats["all"].inspection)
	printTiming("Local answer including loopback transport", stats["all"].localAnswer)
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
