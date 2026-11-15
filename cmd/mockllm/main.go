// Command mockllm is a fake OpenAI-compatible server for demos and tests. It
// echoes the last user message, so you can SEE what the upstream received.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

type message struct {
	Role    string `json:"role"`
	Content any    `json:"content"`
}

func main() {
	addr := flag.String("addr", ":9001", "listen address")
	name := flag.String("name", "mock", "label put in front of every reply")
	capture := flag.Bool("capture", false, "show the received text on a loopback-only demo page")
	localFixture := flag.Bool("local-fixture", false, "simulate local model checks for the offline showcase")
	flag.Parse()

	mux := http.NewServeMux()
	var inbox *captureStore
	if *capture {
		host, _, err := net.SplitHostPort(*addr)
		ip := net.ParseIP(host)
		if err != nil || !ip.IsLoopback() {
			log.Fatal("-capture requires an explicit loopback IP address")
		}
		inbox = &captureStore{perBrowser: os.Getenv("ANTISPY_PUBLIC_DEMO") == "1"}
		inbox.routes(mux)
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("POST /v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Stream   bool      `json:"stream"`
			Messages []message `json:"messages"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		if inbox != nil {
			inbox.forRequest(r).record(req.Messages)
		}
		last := ""
		if n := len(req.Messages); n > 0 {
			last, _ = req.Messages[n-1].Content.(string)
		}
		content := fmt.Sprintf("[%s saw] %s", *name, last)
		if inbox != nil {
			content = last
		}
		// demo triggers: make this fake model leak something on its own
		if strings.Contains(last, "#leak-key") {
			content += " Here is a sample key: AKIAIOSFODNN7EXAMPLE (use it wisely)"
		}
		if strings.Contains(last, "#leak-pem") {
			content += " -----BEGIN RSA PRIVATE KEY-----\nMIIabc"
		}
		if *localFixture && len(req.Messages) > 1 && req.Messages[0].Role == "system" {
			instruction, _ := req.Messages[0].Content.(string)
			switch {
			case strings.HasPrefix(instruction, "You are a data-loss-prevention filter."):
				content = `{"class":"NONE"}`
			case strings.HasPrefix(instruction, "You are a privacy filter."):
				content = `{"entities":[]}`
			}
		}
		if inbox == nil && !*localFixture {
			log.Printf("%s received: %s", *name, last)
		}
		if !req.Stream {
			json.NewEncoder(w).Encode(map[string]any{"choices": []any{
				map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": content}}}})
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		rs := []rune(content)
		for i := 0; i < len(rs); i += 4 {
			c, _ := json.Marshal(map[string]any{"choices": []any{
				map[string]any{"index": 0, "delta": map[string]any{"content": string(rs[i:min(i+4, len(rs))])}}}})
			fmt.Fprintf(w, "data: %s\n\n", c)
			w.(http.Flusher).Flush()
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
	})
	log.Printf("mockllm %q on %s", *name, *addr)
	server := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(server.ListenAndServe())
}
