package gateway

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gju-team/antispy/internal/audit"
)

func TestPilotSeparatesOperatorAndClientCredentials(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorization := r.Header.Get("Authorization")
		if r.Header.Get("X-Antispy-Client-Token") != "" || (authorization != "" && authorization != "Bearer provider-key") {
			t.Error("unexpected upstream authentication headers")
		}
		w.Header().Set("Content-Type", "application/json")
		if authorization == "Bearer provider-key" {
			io.WriteString(w, `{"choices":[{"message":{"content":"provider credential received"}}]}`)
		} else {
			io.WriteString(w, `{"choices":[{"message":{"content":"no provider credential"}}]}`)
		}
	}))
	defer upstream.Close()
	cfg := DefaultConfig()
	cfg.CloudBaseURL = upstream.URL + "/v1"
	cfg.ClientToken = "test-client"
	cfg.OperatorToken = "test-operator"
	log, _ := audit.New("")
	handler := New(cfg, log).Handler()

	testCases := []struct {
		method, path, client, operator, reset string
		status                                int
	}{
		{"GET", "/healthz", "", "", "", 200},
		{"GET", "/api/stats", "test-client", "", "", 401},
		{"GET", "/api/stats", "", "test-operator", "", 200},
		{"POST", "/api/reset", "", "test-operator", "", 403},
		{"POST", "/api/reset", "", "test-operator", "reset", 200},
		{"POST", "/v1/chat/completions", "", "test-operator", "", 401},
		{"POST", "/v1/chat/completions", "test-client", "", "", 200},
		{"POST", "/v1/chat/completions", "test-client", "test-operator", "", 200},
	}
	for _, tc := range testCases {
		t.Run(tc.method+" "+tc.path+" "+tc.client+" "+tc.operator+" "+tc.reset, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{"model":"demo","messages":[{"role":"user","content":"hello"}]}`))
			req.RemoteAddr = "127.0.0.1:10000"
			req.Header.Set("X-Antispy-Client-Token", tc.client)
			req.Header.Set("X-Antispy-Operator-Action", tc.reset)
			if tc.operator != "" {
				req.SetBasicAuth("operator", tc.operator)
			} else {
				req.Header.Set("Authorization", "Bearer provider-key")
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("HTTP %d, want %d", rec.Code, tc.status)
			}
			if tc.path == "/v1/chat/completions" && tc.status == 200 {
				expected := "provider credential received"
				if tc.operator != "" {
					expected = "no provider credential"
				}
				if got := reply(t, rec); got != expected {
					t.Errorf("upstream reply %q, want %q", got, expected)
				}
			}
		})
	}
}

func TestPilotLimitsRequestSizeAndConcurrency(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		io.WriteString(w, `{"choices":[]}`)
	}))
	defer upstream.Close()
	defer close(release)
	cfg := DefaultConfig()
	cfg.CloudBaseURL = upstream.URL + "/v1"
	cfg.MaxInFlight, cfg.MaxRequestBytes = 1, 256
	log, _ := audit.New("")
	handler := New(cfg, log).Handler()
	if result := post(handler, strings.Repeat("x", 300), false); result.Code != 413 {
		t.Fatalf("large request: HTTP %d", result.Code)
	}
	go post(handler, "hello", false)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("first request did not reach the upstream")
	}
	if result := post(handler, "another request", false); result.Code != 429 {
		t.Fatalf("concurrent request: HTTP %d", result.Code)
	}
}
