// Command doceval measures the document classifier against a real model.
//
//	go run ./cmd/doceval -url http://localhost:11434/v1 -model qwen2.5:7b
//
// It reports recall on documents (the leak risk) and false alarms on ordinary
// prompts (the annoyance risk). The prompts are fake, written for this test.
package main

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/gju-team/antispy/internal/detect"
	"github.com/gju-team/antispy/internal/docclass"
)

//go:embed eval.jsonl
var evalData []byte

//go:embed heldout.jsonl
var heldoutData []byte

//go:embed adversarial.jsonl
var adversarialData []byte

type item struct{ Label, Text string }

func load() ([]item, error) { return parse(evalData) }

func loadHeldout() ([]item, error) { return parse(heldoutData) }

func loadAdversarial() ([]item, error) { return parse(adversarialData) }

func parse(data []byte) ([]item, error) {
	var out []item
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var it item
		if err := json.Unmarshal(sc.Bytes(), &it); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, sc.Err()
}

func main() {
	url := flag.String("url", "http://localhost:11434/v1", "OpenAI-compatible local server")
	model := flag.String("model", "qwen2.5:7b", "model name")
	timeout := flag.Duration("timeout", 20*time.Second, "per-prompt timeout")
	file := flag.String("file", "", "JSONL file of {\"label\",\"text\"} lines to test instead of the built-in sets")
	set := flag.String("set", "main", "which prompts: main (used for tuning), heldout (never tuned on), adversarial (written to fool it), all")
	verbose := flag.Bool("v", false, "list every miss and false alarm")
	flag.Parse()

	var items []item
	var err error
	if *file != "" {
		b, rerr := os.ReadFile(*file)
		if rerr == nil {
			items, err = parse(b)
		} else {
			err = rerr
		}
		*set = "file"
	}
	switch *set {
	case "main":
		items, err = load()
	case "heldout":
		items, err = loadHeldout()
	case "adversarial":
		items, err = loadAdversarial()
	case "all":
		var a, b []item
		if a, err = load(); err == nil {
			if b, err = loadHeldout(); err == nil {
				items = append(a, b...)
			}
		}
	case "file":
	default:
		err = fmt.Errorf("-set must be main, heldout, adversarial or all")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	tier := docclass.New(docclass.Config{BaseURL: *url, Model: *model, MinLen: 1, CacheSize: 1})
	var docs, caught, clean, flagged, wrongKind, errs int
	var lat []time.Duration
	for _, it := range items {
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		t0 := time.Now()
		fs, err := tier.Classify(ctx, it.Text)
		cancel()
		lat = append(lat, time.Since(t0))
		if err != nil {
			errs++
			fmt.Printf("ERROR  %v\n", err)
			continue
		}
		got := "NONE"
		if len(fs) > 0 {
			got = fs[0].Type
		}
		want := it.Label
		if want == "NONE" {
			clean++
			if got != "NONE" {
				flagged++
				if *verbose {
					fmt.Printf("FALSE ALARM (%s): %.70q\n", got, it.Text)
				}
			}
			continue
		}
		docs++
		if got != "NONE" {
			caught++
			if got != want {
				wrongKind++ // still kept local, so no leak, but the label differs
			}
		} else if *verbose {
			fmt.Printf("MISSED %s: %.70q\n", want, it.Text)
		}
	}
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	p := func(q float64) time.Duration {
		if len(lat) == 0 {
			return 0
		}
		return lat[int(q*float64(len(lat)-1))].Round(time.Millisecond)
	}
	_ = detect.TypeSourceCode
	fmt.Printf("\nmodel %s, %d prompts (%d documents, %d ordinary)\n", *model, len(items), docs, clean)
	fmt.Printf("documents kept local:   %d of %d  (%.0f%%)  <- leak risk is the rest\n", caught, docs, pct(caught, docs))
	fmt.Printf("  of those, other label: %d (still protected)\n", wrongKind)
	fmt.Printf("false alarms:           %d of %d ordinary prompts (%.0f%%)\n", flagged, clean, pct(flagged, clean))
	fmt.Printf("errors:                 %d\n", errs)
	fmt.Printf("latency median %v, p95 %v\n", p(0.5), p(0.95))
}

func pct(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return 100 * float64(a) / float64(b)
}
