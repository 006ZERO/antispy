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
	"github.com/gju-team/antispy/internal/policy"
)

// clsServer plays the local model for both classifier and chat: requests whose
// system prompt mentions "data-loss-prevention" get the label, others echo.
func clsServer(t *testing.T, label string, delay time.Duration) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		time.Sleep(delay)
		content := "local answer"
		if strings.Contains(string(b), "data-loss-prevention") {
			content = `{"class":"` + label + `"}`
		}
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{
			map[string]any{"message": map[string]any{"role": "assistant", "content": content}}}})
	}))
	t.Cleanup(s.Close)
	return s
}

const prose = "Please rewrite the following paragraph so it sounds friendlier for our board members this quarter."

func clsGateway(t *testing.T, label string, delay time.Duration, onErr string) (http.Handler, *mock) {
	cloud := newMock("cloud")
	t.Cleanup(cloud.Close)
	local := clsServer(t, label, delay)
	cfg := DefaultConfig()
	cfg.CloudBaseURL, cfg.LocalBaseURL = cloud.URL+"/v1", local.URL+"/v1"
	cfg.Classifier = &SemanticConfig{Enabled: true, TimeoutMS: 150}
	if onErr != "" {
		cfg.Classifier.OnError = policy.Action(onErr)
	}
	lg, _ := audit.New("")
	return New(cfg, lg).Handler(), cloud
}

func TestClassifierRoutesFinancialDocLocal(t *testing.T) {
	h, cloud := clsGateway(t, "FINANCIAL_DOC", 0, "")
	rec := post(h, prose, false)
	if rec.Header().Get("X-Antispy-Route") != "local" || !strings.Contains(rec.Header().Get("X-Antispy-Entities"), "FINANCIAL_DOC") {
		t.Fatalf("headers: %v", rec.Header())
	}
	if _, n := cloud.seen(); n != 0 {
		t.Fatal("document reached the cloud")
	}
}

func TestClassifierNoneGoesToCloud(t *testing.T) {
	h, cloud := clsGateway(t, "NONE", 0, "")
	rec := post(h, prose, false)
	if rec.Header().Get("X-Antispy-Route") != "cloud" {
		t.Fatalf("headers: %v", rec.Header())
	}
	if _, n := cloud.seen(); n != 1 {
		t.Fatal("clean prompt should reach the cloud")
	}
}

func TestClassifierTimeoutFailOpenAndClosed(t *testing.T) {
	h, cloud := clsGateway(t, "LEGAL_DOC", 400*time.Millisecond, "")
	rec := post(h, prose, false)
	if rec.Header().Get("X-Antispy-Route") != "cloud" {
		t.Fatalf("default on_error is ALLOW: %v", rec.Header())
	}
	_ = cloud
	h, cloud = clsGateway(t, "LEGAL_DOC", 400*time.Millisecond, "ROUTE_LOCAL")
	rec = post(h, prose, false)
	if rec.Header().Get("X-Antispy-Route") != "local" {
		t.Fatalf("fail-closed should go local: %v", rec.Header())
	}
	if _, n := cloud.seen(); n != 0 {
		t.Fatal("fail-closed leaked to cloud")
	}
}

func TestClassifierSkippedWhenAlreadyLocal(t *testing.T) {
	h, _ := clsGateway(t, "NONE", 400*time.Millisecond, "BLOCK")
	// an IBAN already forces local; the slow classifier must not be consulted
	rec := post(h, "IBAN: JO94CBJO0010000000000131000302 and some more padding text here to pass the minimum length", false)
	if rec.Header().Get("X-Antispy-Route") != "local" {
		t.Fatalf("headers: %v", rec.Header())
	}
}

var _ = httptest.NewRecorder
