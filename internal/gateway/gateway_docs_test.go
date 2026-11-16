package gateway

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gju-team/antispy/internal/audit"
	"github.com/gju-team/antispy/internal/detect"
)

const pastedCode = "why is this slow?\n```go\nfunc total(items []Item) float64 {\n\tsum := 0.0\n\tfor _, it := range items {\n\t\tsum += it.Price\n\t}\n\treturn sum\n}\n```"

func TestPastedCodeStaysLocal(t *testing.T) {
	h, cloud, local := setup(t)
	rec := post(h, pastedCode, false)
	if rec.Header().Get("X-Antispy-Route") != "local" || rec.Header().Get("X-Antispy-Action") != "ROUTE_LOCAL" {
		t.Fatalf("headers: %v", rec.Header())
	}
	if _, n := cloud.seen(); n != 0 {
		t.Fatal("code reached the cloud")
	}
	if sent, _ := local.seen(); !strings.Contains(sent, "func total") {
		t.Fatal("local model should get the original code")
	}
}

func TestConfidentialMarkerStaysLocal(t *testing.T) {
	h, cloud, _ := setup(t)
	rec := post(h, "INTERNAL USE ONLY. Rewrite our Q3 pricing strategy to sound friendlier.", false)
	if rec.Header().Get("X-Antispy-Route") != "local" {
		t.Fatalf("headers: %v", rec.Header())
	}
	if _, n := cloud.seen(); n != 0 {
		t.Fatal("marked document reached the cloud")
	}
}

func TestCompanyKeywordsRedactOrRoute(t *testing.T) {
	cloud, local := newMock("cloud"), newMock("local")
	defer cloud.Close()
	defer local.Close()
	cfg := DefaultConfig()
	cfg.CloudBaseURL, cfg.LocalBaseURL = cloud.URL+"/v1", local.URL+"/v1"
	cfg.CustomRules = []detect.CustomRule{
		{Type: "PROJECT_NAME", Terms: []string{"Falcon-X"}},
		{Type: "ACME_RESTRICTED", Flag: true, Terms: []string{"Acme Restricted"}},
	}
	lg, _ := audit.New("")
	h := New(cfg, lg).Handler()

	// span rule: default action REDACT, reply restored
	rec := post(h, "Summarise the Falcon-X launch plan", false)
	sent, _ := cloud.seen()
	if strings.Contains(sent, "Falcon-X") || !strings.Contains(sent, "[PROJECT_NAME_1]") {
		t.Fatalf("project name leaked: %s", sent)
	}
	if !strings.Contains(reply(t, rec), "Falcon-X") {
		t.Fatal("reply should be restored")
	}

	// flag rule: whole prompt local
	rec = post(h, "Acme Restricted: draft a note", false)
	if rec.Header().Get("X-Antispy-Route") != "local" {
		t.Fatalf("flag rule should route local: %v", rec.Header())
	}
}

func TestDocumentWithoutLocalModelIsBlockedNotRedacted(t *testing.T) {
	cloud := newMock("cloud")
	defer cloud.Close()
	cfg := DefaultConfig()
	cfg.CloudBaseURL, cfg.LocalBaseURL = cloud.URL+"/v1", ""
	lg, _ := audit.New("")
	rec := post(New(cfg, lg).Handler(), pastedCode, false)
	if rec.Code != 400 || rec.Header().Get("X-Antispy-Action") != "BLOCK" {
		t.Fatalf("want BLOCK, got %d %v", rec.Code, rec.Header())
	}
	if _, n := cloud.seen(); n != 0 {
		t.Fatal("code reached the cloud with no local model")
	}
}

func TestCustomRuleConfigIsValidated(t *testing.T) {
	cfg := DefaultConfig()
	cfg.CustomRules = []detect.CustomRule{{Type: "bad type", Terms: []string{"x y"}}}
	if _, err := detect.NewWithOptions(cfg.DetectOptions()); err == nil {
		t.Fatal("bad custom rule accepted")
	}
	off := false
	cfg = DefaultConfig()
	cfg.Code = &CodeConfig{Enabled: &off}
	h, cloud, _ := setup(t)
	_ = h
	_ = cloud
	if !cfg.DetectOptions().DisableCode {
		t.Fatal("code detector should be disabled")
	}
}

func TestLocalMaxTokensCap(t *testing.T) {
	cases := []struct {
		name  string
		req   map[string]any
		limit int
		want  float64
	}{
		{"cap added", map[string]any{}, 120, 120},
		{"larger client limit lowered", map[string]any{"max_tokens": 2000.0}, 120, 120},
		{"smaller client limit kept", map[string]any{"max_tokens": 50.0}, 120, 50},
		{"max_completion_tokens replaced", map[string]any{"max_completion_tokens": 900.0}, 120, 120},
		{"disabled", map[string]any{}, 0, 0},
	}
	for _, c := range cases {
		capLocalTokens(c.req, c.limit)
		got, _ := c.req["max_tokens"].(float64)
		if g2, ok := c.req["max_tokens"].(int); ok {
			got = float64(g2)
		}
		if got != c.want {
			t.Errorf("%s: max_tokens=%v want %v", c.name, c.req["max_tokens"], c.want)
		}
	}
}

func TestLocalCapReachesLocalServerOnly(t *testing.T) {
	cloud, local := newMock("cloud"), newMock("local")
	defer cloud.Close()
	defer local.Close()
	cfg := DefaultConfig()
	cfg.CloudBaseURL, cfg.LocalBaseURL, cfg.LocalMaxTokens = cloud.URL+"/v1", local.URL+"/v1", 77
	lg, _ := audit.New("")
	h := New(cfg, lg).Handler()
	post(h, "IBAN: JO94CBJO0010000000000131000302 here", false) // goes local
	post(h, "hello there, plain question", false)               // goes to cloud
	ls, _ := local.seen()
	cs, _ := cloud.seen()
	if !strings.Contains(ls, `"max_tokens":77`) {
		t.Errorf("local request not capped: %s", ls)
	}
	if strings.Contains(cs, "max_tokens") {
		t.Errorf("cloud request must not be capped: %s", cs)
	}
}

func TestChatPageIsServedAndSafe(t *testing.T) {
	h, _, _ := setup(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/chat", nil))
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Type"), "text/html") || !strings.Contains(body, "Anti-Spy Chat") {
		t.Fatalf("chat page not served: %d %v", rec.Code, rec.Header())
	}
	// text from users and models is shown with textContent only; never inject it as HTML
	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"} {
		if strings.Contains(body, bad) {
			t.Errorf("chat page uses %s", bad)
		}
	}
}

func TestResetCountersOnlyFromThisMachine(t *testing.T) {
	h, _, _ := setup(t)
	post(h, "hello there, plain question", false)
	try := func(addr string) int {
		req := httptest.NewRequest("POST", "/api/reset", nil)
		req.RemoteAddr = addr
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := try("192.168.1.50:5555"); code != 403 {
		t.Fatalf("remote reset must be refused, got %d", code)
	}
	if code := try("[2001:db8::1]:5555"); code != 403 {
		t.Fatalf("remote ipv6 reset must be refused, got %d", code)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/stats", nil))
	if !strings.Contains(rec.Body.String(), `"requests":1`) {
		t.Fatalf("refused reset must not clear anything: %s", rec.Body.String())
	}
	if code := try("127.0.0.1:5555"); code != 200 {
		t.Fatalf("local reset failed: %d", code)
	}
	if code := try("[::1]:5555"); code != 200 {
		t.Fatalf("local ipv6 reset failed: %d", code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/stats", nil))
	if !strings.Contains(rec.Body.String(), `"requests":0`) {
		t.Fatalf("stats not cleared: %s", rec.Body.String())
	}
}
