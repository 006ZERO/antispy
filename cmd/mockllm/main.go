// Command mockllm is a fake OpenAI-compatible server for demos and tests. It
// echoes the last user message, so you can SEE what the upstream received.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"strings"
)

func main() {
	addr := flag.String("addr", ":9001", "listen address")
	name := flag.String("name", "mock", "label put in front of every reply")
	flag.Parse()

	http.HandleFunc("POST /v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Stream   bool `json:"stream"`
			Messages []struct {
				Content any `json:"content"`
			} `json:"messages"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		last := ""
		if n := len(req.Messages); n > 0 {
			last, _ = req.Messages[n-1].Content.(string)
		}
		content := fmt.Sprintf("[%s saw] %s", *name, last)
		// demo triggers: make this fake model leak something on its own
		if strings.Contains(last, "#leak-key") {
			content += " Here is a sample key: AKIAIOSFODNN7EXAMPLE (use it wisely)"
		}
		if strings.Contains(last, "#leak-pem") {
			content += " -----BEGIN RSA PRIVATE KEY-----\nMIIabc"
		}
		log.Printf("%s received: %s", *name, last)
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
	log.Fatal(http.ListenAndServe(*addr, nil))
}
