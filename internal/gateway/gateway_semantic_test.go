package gateway

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gju-team/antispy/internal/audit"
	"github.com/gju-team/antispy/internal/policy"
)

// semServer plays the local model in its "privacy filter" role: it reports any
// of the known names that occur in the text it is shown.
type semServer struct {
	*httptest.Server
	calls atomic.Int32
}

func newSemServer(t *testing.T, delay time.Duration) *semServer {
	s := &semServer{}
	known := []struct{ text, typ string }{{"Sara Haddad", "PERSON"}, {"Petra Logistics LLC", "ORG"}}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		var req struct {
			Messages []struct{ Role, Content string }
		}
		json.Unmarshal(b, &req)
		shown := req.Messages[len(req.Messages)-1].Content
		time.Sleep(delay)
		var ents []map[string]string
		for _, k := range known {
			if strings.Contains(shown, k.text) {
				ents = append(ents, map[string]string{"text": k.text, "type": k.typ})
			}
		}
		out, _ := json.Marshal(map[string]any{"entities": ents})
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{
			map[string]any{"message": map[string]any{"role": "assistant", "content": string(out)}}}})
	}))
	t.Cleanup(s.Close)
	return s
}

func setupSemantic(t *testing.T, delay time.Duration, sc SemanticConfig) (http.Handler, *mock, *mock, *semServer) {
	cloud, local, sem := newMock("cloud"), newMock("local"), newSemServer(t, delay)
	t.Cleanup(func() { cloud.Close(); local.Close() })
	cfg := DefaultConfig()
	cfg.CloudBaseURL, cfg.LocalBaseURL, cfg.LocalModel = cloud.URL+"/v1", local.URL+"/v1", "qwen-test"
	sc.Enabled, sc.BaseURL, sc.Model = true, sem.URL+"/v1", "judge"
	cfg.Semantic = &sc
	lg, _ := audit.New("")
	return New(cfg, lg).Handler(), cloud, local, sem
}

func TestSemanticNamesAreRedactedAndRestored(t *testing.T) {
	h, cloud, _, sem := setupSemantic(t, 0, SemanticConfig{})
	in := "Draft an email to Sara Haddad at Petra Logistics LLC about the budget"
	rec := post(h, in, false)

	sent, _ := cloud.seen()
	if strings.Contains(sent, "Sara Haddad") || strings.Contains(sent, "Petra Logistics") {
		t.Fatalf("a name reached the cloud: %s", sent)
	}
	if !strings.Contains(sent, "[PERSON_NAME_1]") || !strings.Contains(sent, "[ORG_NAME_1]") {
		t.Fatalf("placeholders missing: %s", sent)
	}
	if got := reply(t, rec); got != "cloud: "+in {
		t.Fatalf("not restored: %q", got)
	}
	if rec.Header().Get("X-Antispy-Action") != "REDACT" ||
		rec.Header().Get("X-Antispy-Entities") != "ORG_NAME=1,PERSON_NAME=1" {
		t.Fatalf("headers: %v", rec.Header())
	}
	// counted once, redacted from the same findings: the model is asked only once
	if sem.calls.Load() != 1 {
		t.Fatalf("semantic model called %d times, want 1", sem.calls.Load())
	}
	ev := lastEvent(t, h)
	if ev.SemanticMillis < 0 || ev.DetectMicros > 50_000 {
		t.Fatalf("audit timings wrong (fast-rule time must not include the model): %+v", ev)
	}
}

func TestSemanticWorksInStreamingToo(t *testing.T) {
	h, cloud, _, _ := setupSemantic(t, 0, SemanticConfig{})
	in := "Draft an email to Sara Haddad please"
	rec := post(h, in, true)
	if sent, _ := cloud.seen(); strings.Contains(sent, "Sara Haddad") {
		t.Fatal("name reached the cloud")
	}
	if got := sseText(t, rec.Body.String()); got != "cloud: "+in {
		t.Fatalf("stream not restored: %q", got)
	}
}

func TestSemanticRepeatedPromptUsesCache(t *testing.T) {
	h, _, _, sem := setupSemantic(t, 0, SemanticConfig{})
	for i := 0; i < 3; i++ {
		post(h, "Email Sara Haddad the report", false)
	}
	if sem.calls.Load() != 1 {
		t.Fatalf("model called %d times for the same prompt", sem.calls.Load())
	}
}

func TestSemanticSkippedWhenPromptAlreadyGoesLocal(t *testing.T) {
	h, cloud, _, sem := setupSemantic(t, 0, SemanticConfig{})
	rec := post(h, "Sara Haddad's IBAN: JO94CBJO0010000000000131000302", false)
	if rec.Header().Get("X-Antispy-Route") != "local" || sem.calls.Load() != 0 {
		t.Fatalf("route=%s semantic calls=%d", rec.Header().Get("X-Antispy-Route"), sem.calls.Load())
	}
	if _, n := cloud.seen(); n != 0 {
		t.Fatal("cloud called")
	}
}

func TestSemanticNeverBeatsARegexFinding(t *testing.T) {
	// "Sara Haddad" is inside an e-mail address: the structured finding wins, one placeholder only
	h, cloud, _, _ := setupSemantic(t, 0, SemanticConfig{})
	post(h, "contact Sara Haddad <sara.haddad@example.jo> today", false)
	sent, _ := cloud.seen()
	if strings.Contains(sent, "sara.haddad@") || strings.Count(sent, "[EMAIL_1]") != 1 || !strings.Contains(sent, "[PERSON_NAME_1]") {
		t.Fatalf("unexpected redaction: %s", sent)
	}
}

func TestSlowSemanticModelFailsOpenByDefault(t *testing.T) {
	h, cloud, _, _ := setupSemantic(t, 400*time.Millisecond, SemanticConfig{TimeoutMS: 60})
	t0 := time.Now()
	rec := post(h, "Email Sara Haddad the report", false)
	if time.Since(t0) > 350*time.Millisecond {
		t.Fatalf("request waited for the slow model: %v", time.Since(t0))
	}
	if rec.Code != 200 {
		t.Fatalf("request must still succeed: %d", rec.Code)
	}
	// fail-open: the fast rules still ran, but the name was not caught
	if sent, _ := cloud.seen(); !strings.Contains(sent, "Sara Haddad") {
		t.Fatalf("expected fail-open behaviour: %s", sent)
	}
	if ev := lastEvent(t, h); !strings.Contains(ev.Reason, "semantic tier skipped (timeout)") {
		t.Fatalf("skip must be visible in the audit log: %+v", ev)
	}
}

func TestSlowSemanticModelCanFailClosed(t *testing.T) {
	h, cloud, local, _ := setupSemantic(t, 400*time.Millisecond, SemanticConfig{TimeoutMS: 60, OnError: policy.RouteLocal})
	rec := post(h, "Email Sara Haddad the report", false)
	if rec.Header().Get("X-Antispy-Route") != "local" {
		t.Fatalf("route=%s", rec.Header().Get("X-Antispy-Route"))
	}
	if _, n := cloud.seen(); n != 0 {
		t.Fatal("cloud must not be called when the semantic check could not run")
	}
	if sent, _ := local.seen(); !strings.Contains(sent, "Sara Haddad") {
		t.Fatalf("local should get the original text: %s", sent)
	}

	h2, _, _, _ := setupSemantic(t, 400*time.Millisecond, SemanticConfig{TimeoutMS: 60, OnError: policy.Block})
	if rec := post(h2, "Email Sara Haddad the report", false); rec.Code != 400 {
		t.Fatalf("want 400, got %d", rec.Code)
	}
}

func TestSemanticModelDownDoesNotBreakRequests(t *testing.T) {
	cloud := newMock("cloud")
	defer cloud.Close()
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close() // nothing listens any more
	cfg := DefaultConfig()
	cfg.CloudBaseURL = cloud.URL + "/v1"
	cfg.Semantic = &SemanticConfig{Enabled: true, BaseURL: dead.URL + "/v1", Model: "x"}
	lg, _ := audit.New("")
	rec := post(New(cfg, lg).Handler(), "Call 0791234567 about the report", false)
	if rec.Code != 200 || strings.Contains(func() string { s, _ := cloud.seen(); return s }(), "0791234567") {
		t.Fatalf("fast rules must keep working: %d", rec.Code)
	}
}

func TestPlaygroundScanUsesSemanticTier(t *testing.T) {
	h, _, _, _ := setupSemantic(t, 0, SemanticConfig{})
	req := httptest.NewRequest("POST", "/api/scan", strings.NewReader(`{"text":"Email Sara Haddad the report"}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out struct {
		Action   string
		Redacted string
		Semantic bool
	}
	json.Unmarshal(rec.Body.Bytes(), &out)
	if out.Action != "REDACT" || out.Redacted != "Email [PERSON_NAME_1] the report" || !out.Semantic {
		t.Fatalf("got %s", rec.Body)
	}
}

func TestSemanticConfigFromEnv(t *testing.T) {
	t.Setenv("ANTISPY_SEMANTIC", "1")
	cfg, err := LoadConfig("")
	if err != nil || cfg.Semantic == nil || !cfg.Semantic.Enabled {
		t.Fatalf("env switch failed: %v %+v", err, cfg.Semantic)
	}
}

func TestSemanticOnErrorIsValidated(t *testing.T) {
	write := func(body string) string {
		p := filepath.Join(t.TempDir(), "c.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err := LoadConfig(write(`{"semantic":{"enabled":true,"on_error":"REDACT"}}`)); err == nil {
		t.Fatal("on_error REDACT makes no sense and must be rejected")
	}
	for _, ok := range []string{"ALLOW", "ROUTE_LOCAL", "BLOCK"} {
		if _, err := LoadConfig(write(`{"semantic":{"enabled":true,"on_error":"` + ok + `"}}`)); err != nil {
			t.Fatalf("%s should be accepted: %v", ok, err)
		}
	}
	// a policy section without "default" must load
	if _, err := LoadConfig(write(`{"policy":{"rules":[{"types":["EMAIL"],"action":"BLOCK"}]}}`)); err != nil {
		t.Fatalf("policy without default: %v", err)
	}
}
