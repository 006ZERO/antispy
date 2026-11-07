package gateway

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gju-team/antispy/internal/audit"
	"github.com/gju-team/antispy/internal/policy"
)

// mock is a tiny OpenAI-compatible server that echoes the last user message.
type mock struct {
	*httptest.Server
	mu    sync.Mutex
	last  string
	calls int
}

func newMock(name string) *mock {
	m := &mock{}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		m.mu.Lock()
		m.last, m.calls = string(b), m.calls+1
		m.mu.Unlock()
		var req struct {
			Stream   bool `json:"stream"`
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		json.Unmarshal(b, &req)
		last := req.Messages[len(req.Messages)-1].Content
		content := name + ": " + last
		// triggers that make the "model" leak something by itself
		if strings.Contains(last, "#leak-key") {
			content += " Here is a key: AKIAIOSFODNN7EXAMPLE ok"
		}
		if strings.Contains(last, "#leak-pem") {
			content += " -----BEGIN RSA PRIVATE KEY-----\nMIIabc"
		}
		if !req.Stream {
			json.NewEncoder(w).Encode(map[string]any{"choices": []any{
				map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": content}}}})
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for i := 0; i < len(content); i += 3 { // 3-byte chunks split placeholders on purpose
			j := min(i+3, len(content))
			c, _ := json.Marshal(map[string]any{"choices": []any{
				map[string]any{"index": 0, "delta": map[string]any{"content": content[i:j]}}}})
			fmt.Fprintf(w, "data: %s\n\n", c)
			w.(http.Flusher).Flush()
		}
		fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	return m
}

func (m *mock) seen() (string, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.last, m.calls
}

func setup(t *testing.T) (h http.Handler, cloud, local *mock) {
	cloud, local = newMock("cloud"), newMock("local")
	t.Cleanup(func() { cloud.Close(); local.Close() })
	cfg := DefaultConfig()
	cfg.CloudBaseURL, cfg.LocalBaseURL, cfg.LocalModel = cloud.URL+"/v1", local.URL+"/v1", "qwen-test"
	lg, _ := audit.New("")
	return New(cfg, lg).Handler(), cloud, local
}

func post(h http.Handler, user string, stream bool) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]any{"model": "gpt-x", "stream": stream,
		"messages": []any{map[string]any{"role": "user", "content": user}}})
	req := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer sk-user-cloud-key")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func reply(t *testing.T, rec *httptest.ResponseRecorder) string {
	var r struct {
		Choices []struct {
			Message struct{ Content string } `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil || len(r.Choices) == 0 {
		t.Fatalf("bad reply %d: %s", rec.Code, rec.Body.String())
	}
	return r.Choices[0].Message.Content
}

func TestCleanPromptGoesToCloudUntouched(t *testing.T) {
	h, cloud, local := setup(t)
	rec := post(h, "Explain goroutines", false)
	if rec.Header().Get("X-Antispy-Action") != "ALLOW" || reply(t, rec) != "cloud: Explain goroutines" {
		t.Fatalf("unexpected: %s %s", rec.Header(), rec.Body)
	}
	if _, n := local.seen(); n != 0 {
		t.Fatal("local must not be called")
	}
	_ = cloud
}

func TestRedactAndRestore(t *testing.T) {
	h, cloud, local := setup(t)
	in := "Call Ahmad on 0791234567 or ahmad@example.jo please"
	rec := post(h, in, false)
	sent, _ := cloud.seen()
	if strings.Contains(sent, "0791234567") || strings.Contains(sent, "ahmad@example.jo") {
		t.Fatalf("SENSITIVE DATA REACHED THE CLOUD: %s", sent)
	}
	if !strings.Contains(sent, "[PHONE_1]") || !strings.Contains(sent, "[EMAIL_1]") {
		t.Fatalf("placeholders missing: %s", sent)
	}
	if got := reply(t, rec); got != "cloud: "+in {
		t.Fatalf("not restored: %q", got)
	}
	if rec.Header().Get("X-Antispy-Action") != "REDACT" || rec.Header().Get("X-Antispy-Route") != "cloud" {
		t.Fatalf("headers: %v", rec.Header())
	}
	if _, n := local.seen(); n != 0 {
		t.Fatal("local must not be called")
	}
}

func TestSecretRoutesLocalWithOriginalText(t *testing.T) {
	h, cloud, local := setup(t)
	in := "debug this: aws key AKIAIOSFODNN7EXAMPLE fails"
	rec := post(h, in, false)
	if _, n := cloud.seen(); n != 0 {
		t.Fatal("CLOUD WAS CALLED WITH A SECRET")
	}
	sent, _ := local.seen()
	if !strings.Contains(sent, "AKIAIOSFODNN7EXAMPLE") || !strings.Contains(sent, "qwen-test") {
		t.Fatalf("local should get original text and local model name: %s", sent)
	}
	if rec.Header().Get("X-Antispy-Route") != "local" || reply(t, rec) != "local: "+in {
		t.Fatalf("bad local reply: %v %s", rec.Header(), rec.Body)
	}
}

func TestPrivateKeyIsBlocked(t *testing.T) {
	h, cloud, local := setup(t)
	rec := post(h, "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", false)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "antispy_blocked") {
		t.Fatalf("want 400 block, got %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "MIIabc") {
		t.Fatal("error message echoed the secret")
	}
	if _, n := cloud.seen(); n != 0 {
		t.Fatal("cloud called")
	}
	if _, n := local.seen(); n != 0 {
		t.Fatal("local called")
	}
}

func TestStreamingRestoresSplitPlaceholders(t *testing.T) {
	h, cloud, _ := setup(t)
	in := "Call Ahmad on 0791234567 or ahmad@example.jo please"
	rec := post(h, in, true)
	sent, _ := cloud.seen()
	if strings.Contains(sent, "0791234567") {
		t.Fatal("leak")
	}
	var got strings.Builder
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if !strings.HasPrefix(line, "data: {") {
			continue
		}
		var c struct {
			Choices []struct {
				Delta struct{ Content string } `json:"delta"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(line[6:]), &c); err != nil {
			t.Fatalf("bad chunk %q: %v", line, err)
		}
		got.WriteString(c.Choices[0].Delta.Content)
	}
	if got.String() != "cloud: "+in {
		t.Fatalf("stream not restored: %q", got.String())
	}
	if !strings.Contains(rec.Body.String(), "[DONE]") {
		t.Fatal("missing [DONE]")
	}
}

func TestLocalUnavailableFallsBackToRedact(t *testing.T) {
	cloud := newMock("cloud")
	defer cloud.Close()
	cfg := DefaultConfig()
	cfg.CloudBaseURL, cfg.LocalBaseURL = cloud.URL+"/v1", ""
	lg, _ := audit.New("")
	rec := post(New(cfg, lg).Handler(), "key AKIAIOSFODNN7EXAMPLE here", false)
	sent, _ := cloud.seen()
	if strings.Contains(sent, "AKIAIOSFODNN7EXAMPLE") || rec.Header().Get("X-Antispy-Action") != "REDACT" {
		t.Fatalf("secret leaked or wrong action: %s %v", sent, rec.Header())
	}
}

func TestAuditHasNoValues(t *testing.T) {
	h, _, _ := setup(t)
	post(h, "mail ahmad@example.jo", false)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/events", nil))
	if strings.Contains(rec.Body.String(), "ahmad") || !strings.Contains(rec.Body.String(), "EMAIL") {
		t.Fatalf("audit output wrong: %s", rec.Body)
	}
}

// ---------- output scanning ----------

func sseText(t *testing.T, body string) string {
	var got strings.Builder
	for _, line := range strings.Split(body, "\n") {
		if !strings.HasPrefix(line, "data: {") {
			continue
		}
		var c struct {
			Choices []struct {
				Delta struct{ Content string } `json:"delta"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(line[6:]), &c); err != nil {
			t.Fatalf("bad chunk %q: %v", line, err)
		}
		if len(c.Choices) > 0 {
			got.WriteString(c.Choices[0].Delta.Content)
		}
	}
	return got.String()
}

func lastEvent(t *testing.T, h http.Handler) audit.Event {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/events", nil))
	var evs []audit.Event
	if err := json.Unmarshal(rec.Body.Bytes(), &evs); err != nil || len(evs) == 0 {
		t.Fatalf("events: %v %s", err, rec.Body)
	}
	return evs[0]
}

func TestReplyKeyIsRedacted(t *testing.T) {
	h, _, _ := setup(t)
	rec := post(h, "Show me a sample config #leak-key please", false)
	got := reply(t, rec)
	if strings.Contains(got, "AKIA") || !strings.Contains(got, "[REDACTED_API_KEY]") {
		t.Fatalf("model-leaked key reached the user: %q", got)
	}
	if rec.Header().Get("X-Antispy-Out-Action") != "REDACT" {
		t.Fatalf("headers: %v", rec.Header())
	}
	if ev := lastEvent(t, h); ev.OutAction != "REDACT" || ev.OutEntities["API_KEY"] != 1 {
		t.Fatalf("audit: %+v", ev)
	}
}

func TestReplyPrivateKeyIsWithheld(t *testing.T) {
	h, _, _ := setup(t)
	rec := post(h, "give me something #leak-pem", false)
	if strings.Contains(rec.Body.String(), "PRIVATE KEY-----") || strings.Contains(rec.Body.String(), "MIIabc") {
		t.Fatalf("private key reached the user: %s", rec.Body)
	}
	var r struct {
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct{ Content string }
		}
	}
	json.Unmarshal(rec.Body.Bytes(), &r)
	if r.Choices[0].FinishReason != "content_filter" || !strings.Contains(r.Choices[0].Message.Content, "withheld") {
		t.Fatalf("want content_filter, got %s", rec.Body)
	}
	if ev := lastEvent(t, h); ev.OutAction != "BLOCK" {
		t.Fatalf("audit: %+v", ev)
	}
}

func TestStreamedReplyKeyIsRedactedEvenWhenSplit(t *testing.T) {
	h, _, _ := setup(t)
	filler := strings.Repeat("lorem ipsum dolor sit amet ", 30) // longer than the hold-back window
	prompt := filler + "#leak-key"
	rec := post(h, prompt, true)
	body := rec.Body.String()
	if strings.Contains(body, "AKIA") || strings.Contains(body, "IOSFODNN7") {
		t.Fatal("a fragment of the leaked key was streamed to the user")
	}
	want := "cloud: " + prompt + " Here is a key: [REDACTED_API_KEY] ok"
	if got := sseText(t, body); got != want {
		t.Fatalf("stream text wrong:\n got %q\nwant %q", got[max(0, len(got)-90):], want[max(0, len(want)-90):])
	}
	if !strings.Contains(body, "[DONE]") {
		t.Fatal("missing [DONE]")
	}
	if ev := lastEvent(t, h); ev.OutAction != "REDACT" || ev.OutEntities["API_KEY"] != 1 {
		t.Fatalf("audit: %+v", ev)
	}
}

func TestStreamedReplyPrivateKeyEndsStream(t *testing.T) {
	h, _, _ := setup(t)
	rec := post(h, strings.Repeat("word ", 100)+"#leak-pem", true)
	body := rec.Body.String()
	if strings.Contains(body, "BEGIN") || strings.Contains(body, "PRIVATE KEY") || strings.Contains(body, "MIIabc") {
		t.Fatalf("key material streamed; tail: %s", body[max(0, len(body)-400):])
	}
	if !strings.Contains(body, "content_filter") || !strings.HasSuffix(strings.TrimSpace(body), "[DONE]") {
		t.Fatalf("stream not terminated properly: %s", body[max(0, len(body)-200):])
	}
	if ev := lastEvent(t, h); ev.OutAction != "BLOCK" {
		t.Fatalf("audit: %+v", ev)
	}
}

// The reply scan must see placeholders, not restored values. Here the policy
// would redact PHONE in replies, yet the user's own phone must still come back.
func TestOutputScanRunsBeforeRestore(t *testing.T) {
	cloud, local := newMock("cloud"), newMock("local")
	defer cloud.Close()
	defer local.Close()
	cfg := DefaultConfig()
	cfg.CloudBaseURL, cfg.LocalBaseURL = cloud.URL+"/v1", local.URL+"/v1"
	cfg.Output = &policy.Output{Enabled: true, Default: policy.Allow,
		Rules: []policy.Rule{{Types: []string{"PHONE", "EMAIL"}, Action: policy.Redact}}}
	lg, _ := audit.New("")
	h := New(cfg, lg).Handler()

	in := "Call Ahmad on 0791234567 or ahmad@example.jo please"
	for _, stream := range []bool{false, true} {
		rec := post(h, in, stream)
		var got string
		if stream {
			got = sseText(t, rec.Body.String())
		} else {
			got = reply(t, rec)
		}
		if got != "cloud: "+in {
			t.Fatalf("stream=%v: restored values were re-redacted or lost: %q", stream, got)
		}
	}
}

func TestLocalReplyIsNotOutputScanned(t *testing.T) {
	h, _, _ := setup(t)
	in := "debug AKIAIOSFODNN7EXAMPLE"
	if got := reply(t, post(h, in, false)); got != "local: "+in {
		t.Fatalf("local echo of the user's own secret must be left alone: %q", got)
	}
}

func TestOutputScanCanBeDisabled(t *testing.T) {
	cloud := newMock("cloud")
	defer cloud.Close()
	cfg := DefaultConfig()
	cfg.CloudBaseURL = cloud.URL + "/v1"
	cfg.Output = &policy.Output{Enabled: false}
	lg, _ := audit.New("")
	got := reply(t, post(New(cfg, lg).Handler(), "x #leak-key", false))
	if !strings.Contains(got, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("disabled scanner must not touch the reply: %q", got)
	}
}
