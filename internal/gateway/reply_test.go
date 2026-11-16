package gateway

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gju-team/antispy/internal/audit"
	"github.com/gju-team/antispy/internal/policy"
)

func TestUpstreamRedirectsAreNeverFollowed(t *testing.T) {
	var calls atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer destination.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", destination.URL)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	for _, mode := range []string{"cloud", "local", "classifier", "semantic"} {
		t.Run(mode, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.CloudBaseURL, cfg.LocalBaseURL = redirect.URL, redirect.URL
			prompt, want := "Explain goroutines", 502
			switch mode {
			case "local":
				prompt = "INTERNAL USE ONLY. Summarize the report."
			case "classifier":
				cfg.Classifier = &SemanticConfig{Enabled: true, MinLen: 1, OnError: policy.Block}
				want = 400
			case "semantic":
				cfg.Semantic = &SemanticConfig{Enabled: true, MinLen: 1, OnError: policy.Block}
				want = 400
			}
			log, _ := audit.New("")
			rec := post(New(cfg, log).Handler(), prompt, false)
			if rec.Code != want || calls.Load() != 0 || rec.Header().Get("Location") != "" {
				t.Fatalf("status %d, redirected calls %d", rec.Code, calls.Load())
			}
		})
	}
}

func TestUnsupportedModelRepliesAndLimits(t *testing.T) {
	const role = "data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\"}}]}\n\n"
	const unsupported = "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"function\":{\"arguments\":\"fixture-value\"}}]}}]}\n\n"
	for _, tc := range []struct {
		name, mime, body string
		status           int
	}{
		{"malformed JSON", "application/json", "{", 502},
		{"tool reply", "application/json", `{"choices":[{"message":{"content":"ok","tool_calls":[{"function":{"arguments":"fixture-value"}}]}}]}`, 502},
		{"unknown reply field", "application/json", `{"choices":[{"message":{"content":"ok","extra":"fixture-value"}}]}`, 502},
		{"annotation content", "application/json", `{"choices":[{"message":{"content":"ok","annotations":[{"text":"fixture-value"}]}}]}`, 502},
		{"refusal text", "application/json", `{"choices":[{"message":{"content":"","refusal":"fixture-value"}}]}`, 502},
		{"oversized reply", "application/json", strings.Repeat(" ", maxReplyBytes+1), 502},
		{"unsupported first event", "text/event-stream", unsupported, 502},
		{"unsupported later event", "text/event-stream", role + unsupported, 200},
		{"truncated stream", "text/event-stream", role + "data: {", 200},
		{"oversized frame", "text/event-stream", role + "data: " + strings.Repeat(" ", maxEventBytes) + "\n\n", 200},
		{"oversized stream", "text/event-stream", role + strings.Repeat(":"+strings.Repeat(" ", 4096)+"\n\n", maxReplyBytes/4096+1), 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tc.mime)
				io.WriteString(w, tc.body)
			}))
			defer upstream.Close()
			cfg := DefaultConfig()
			cfg.CloudBaseURL = upstream.URL
			log, _ := audit.New("")
			rec := post(New(cfg, log).Handler(), "Hello", tc.mime == "text/event-stream")
			if rec.Code != tc.status || !strings.Contains(rec.Body.String(), "upstream_error") ||
				strings.Contains(rec.Body.String(), "fixture-value") || len(rec.Body.String()) > 1024 {
				t.Fatalf("unexpected status %d or response content (length %d)", rec.Code, rec.Body.Len())
			}
		})
	}
}

func TestOpenAITextReplyMetadata(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), `"stream":true`) {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\"object\":\"chat.completion.chunk\",\"obfuscation\":\"padding\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"refusal\":null}}]}\n\n")
			fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hello\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"chatcmpl-fixture","object":"chat.completion","created":1741569952,"model":"text-model","choices":[{"index":0,"message":{"role":"assistant","content":"Hello","refusal":null,"annotations":[]},"finish_reason":"stop","logprobs":null}],"service_tier":"default"}`)
	}))
	defer upstream.Close()
	cfg := DefaultConfig()
	cfg.CloudBaseURL = upstream.URL
	log, _ := audit.New("")
	h := New(cfg, log).Handler()
	for _, stream := range []bool{false, true} {
		rec := post(h, "Hello", stream)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"content":"Hello"`) ||
			strings.Contains(rec.Body.String(), "obfuscation") {
			t.Errorf("stream=%v: unexpected reply %d %s", stream, rec.Code, rec.Body)
		}
	}
}

func TestTextStreamKeepsRoleFinishAndUsage(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\"},\"index\":0}]}\r\n\r\n")
		fmt.Fprint(w, "data: {\"choices\":[\n"+"data: {\"delta\":{\"content\":\"Hello\"},\"index\":0}]}\n\n")
		fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{},\"index\":0,\"finish_reason\":\"stop\"}]}\n\n")
		fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":1,\"total_tokens\":4}}\n\ndata: [DONE]\n\n")
	}))
	defer upstream.Close()
	cfg := DefaultConfig()
	cfg.CloudBaseURL = upstream.URL
	log, _ := audit.New("")
	rec := post(New(cfg, log).Handler(), "Hello", true)
	for _, expected := range []string{`"role":"assistant"`, `"content":"Hello"`, `"finish_reason":"stop"`, `"total_tokens":4`, "[DONE]"} {
		if !strings.Contains(rec.Body.String(), expected) {
			t.Errorf("missing %s from validated stream", expected)
		}
	}
}
