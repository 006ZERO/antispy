package gateway

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gju-team/antispy/internal/audit"
)

func TestStrictTextRouting(t *testing.T) {
	tests := []struct {
		name, label, prompt, route, action string
		status                             int
		delay                              time.Duration
		noLocal, badNames                  bool
	}{
		{name: "valid NONE", label: "NONE", route: "cloud", action: "ALLOW", status: 200},
		{name: "invalid class", label: "UNKNOWN", route: "none", action: "BLOCK", status: 400},
		{name: "missing class", label: "", route: "none", action: "BLOCK", status: 400},
		{name: "missing name findings array", label: "NONE", badNames: true, route: "none", action: "BLOCK", status: 400},
		{name: "classifier timeout", label: "NONE", delay: 150 * time.Millisecond, route: "none", action: "BLOCK", status: 400},
		{name: "oversized Arabic text", prompt: strings.Repeat("ب", 3001), route: "local", action: "ROUTE_LOCAL", status: 200},
		{name: "oversized without local server", prompt: strings.Repeat("ب", 3001), noLocal: true, route: "none", action: "BLOCK", status: 400},
		{name: "local detector unavailable", noLocal: true, route: "none", action: "BLOCK", status: 400},
		{name: "payroll classifier label", label: "HR_RECORD", route: "local", action: "ROUTE_LOCAL", status: 200},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cloud := newMock("cloud")
			t.Cleanup(cloud.Close)
			local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				payload, _ := io.ReadAll(r.Body)
				content := "local answer"
				if strings.Contains(string(payload), "data-loss-prevention") {
					time.Sleep(tc.delay)
					content = `{"class":"` + tc.label + `"}`
				} else if strings.Contains(string(payload), "You are a privacy filter") {
					content = `{"entities":[]}`
					if tc.badNames {
						content = `{}`
					}
				}
				json.NewEncoder(w).Encode(map[string]any{"choices": []any{
					map[string]any{"message": map[string]string{"content": content}},
				}})
			}))
			t.Cleanup(local.Close)
			cfg := DefaultConfig()
			cfg.StrictText = true
			cfg.CloudBaseURL, cfg.LocalBaseURL = cloud.URL+"/v1", local.URL+"/v1"
			if tc.noLocal {
				cfg.LocalBaseURL = ""
			}
			cfg.Classifier = &SemanticConfig{Enabled: true, TimeoutMS: 75, MinLen: 1}
			cfg.Semantic = &SemanticConfig{Enabled: true, MinLen: 1}
			log, _ := audit.New("")
			prompt := tc.prompt
			if prompt == "" {
				prompt = prose
			}
			reply := post(New(cfg, log).Handler(), prompt, false)
			if reply.Code != tc.status || reply.Header().Get("X-Antispy-Action") != tc.action ||
				reply.Header().Get("X-Antispy-Route") != tc.route {
				t.Fatalf("status %d, headers %v, body %s", reply.Code, reply.Header(), reply.Body)
			}
			expectedCalls := 0
			if tc.route == "cloud" {
				expectedCalls = 1
			}
			if _, n := cloud.seen(); n != expectedCalls {
				t.Fatalf("cloud calls = %d, want %d", n, expectedCalls)
			}
		})
	}
}

func TestStrictTextRejectsUnsupportedInputBeforeForwarding(t *testing.T) {
	cloud := newMock("cloud")
	t.Cleanup(cloud.Close)
	cfg := DefaultConfig()
	cfg.StrictText = true
	cfg.CloudBaseURL, cfg.LocalBaseURL = cloud.URL+"/v1", cloud.URL+"/v1"
	log, _ := audit.New("")
	handler := New(cfg, log).Handler()
	for _, request := range []string{
		`null`,
		`{"model":"demo","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"demo"}}]}]}`,
		`{"model":"demo","messages":[{"role":"user","content":"hello","name":"example"}]}`,
		`{"model":"demo","messages":[{"role":"user","content":"hello"}],"tools":[]}`,
		`{"model":"demo","messages":[{"role":"user","content":"hello"}],"stream":"true"}`,
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(request)))
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), "unsupported_request") ||
			rec.Header().Get("X-Antispy-Action") != "BLOCK" {
			t.Errorf("unsupported request got HTTP %d %s", rec.Code, rec.Body)
		}
	}
	if _, n := cloud.seen(); n != 0 {
		t.Fatal("unsupported request reached an upstream")
	}
}
