package gateway

import (
	"bytes"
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

func TestDeliveryReceiptTracksCloudAndLocalRequests(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%t", stream), func(t *testing.T) {
			h, cloud, local := setup(t)
			phone := "٠٧٩١٢٣٤٥٦٧"
			rec := post(h, "Call "+phone+" or again at "+phone, stream)
			if rec.Code != 200 || rec.Header().Get(deliveryHeader) != deliveryResponded ||
				rec.Header().Get("X-Antispy-Placeholders") != "PHONE=1" {
				t.Fatalf("unexpected redaction receipt: %d %v", rec.Code, rec.Header())
			}
			if sent, n := cloud.seen(); n != 1 || strings.Contains(sent, phone) || strings.Count(sent, "[PHONE_1]") != 2 {
				t.Fatal("the receiver must see two instances of the same placeholder")
			}

			rec = post(h, "INTERNAL USE ONLY. Rewrite our pricing plan.", stream)
			if rec.Code != 200 || rec.Header().Get(deliveryHeader) != deliveryResponded ||
				rec.Header().Get("X-Antispy-Route") != "local" || rec.Header().Get("X-Antispy-Placeholders") != "" {
				t.Fatalf("unexpected local receipt: %d %v", rec.Code, rec.Header())
			}
			if _, n := local.seen(); n != 1 {
				t.Fatal("the local endpoint must receive one request")
			}

			rec = post(h, "Here is a private key: -----BEGIN RSA PRIVATE KEY-----\nMIIabc", stream)
			if rec.Code != 400 || rec.Header().Get(deliveryHeader) != deliveryNotSent ||
				rec.Header().Get("X-Antispy-Route") != "none" {
				t.Fatalf("unexpected block receipt: %d %v", rec.Code, rec.Header())
			}
			if _, n := cloud.seen(); n != 1 {
				t.Fatal("local and blocked requests must leave the cloud count unchanged")
			}
		})
	}
}

func TestLiteralPlaceholderSurvivesRestoration(t *testing.T) {
	h, cloud, _ := setup(t)
	prompt := "Keep [PHONE_1] as typed, or call 0791234567."
	for _, stream := range []bool{false, true} {
		rec := post(h, prompt, stream)
		sent, _ := cloud.seen()
		if rec.Code != 200 || strings.Contains(sent, "0791234567") ||
			!strings.Contains(sent, "[PHONE_1]") || !strings.Contains(sent, "[PHONE_2]") ||
			rec.Header().Get("X-Antispy-Placeholders") != "PHONE=1" {
			t.Fatalf("stream=%v: wrong outbound placeholders or receipt", stream)
		}
		if stream {
			if !strings.Contains(rec.Body.String(), "[PHONE_1]") || !strings.Contains(rec.Body.String(), "0791234567") {
				t.Fatalf("literal and restored phone missing from stream: %s", rec.Body)
			}
		} else if got := reply(t, rec); got != "cloud: "+prompt {
			t.Fatalf("restoration changed the original: %q", got)
		}
	}
}

func TestDeliveryReceiptRemainsUnconfirmedWithoutUpstreamResponse(t *testing.T) {
	readBody := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		readBody <- string(body)
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		conn.Close()
	}))
	defer upstream.Close()
	cfg := DefaultConfig()
	cfg.CloudBaseURL = upstream.URL
	log, _ := audit.New("")
	rec := post(New(cfg, log).Handler(), "Explain goroutines", true)
	if rec.Code != 502 || rec.Header().Get(deliveryHeader) != deliveryUnconfirmed {
		t.Fatalf("unexpected receipt after connection failure: %d %v", rec.Code, rec.Header())
	}
	select {
	case body := <-readBody:
		if !strings.Contains(body, "Explain goroutines") {
			t.Fatal("endpoint did not read the prompt")
		}
	default:
		t.Fatal("endpoint did not read the request before closing")
	}
	events := log.Recent(1)
	if len(events) != 1 || events[0].Delivery != deliveryUnconfirmed || events[0].Route != "cloud" {
		t.Fatalf("unexpected audit metadata: %+v", events)
	}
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
	in := "debug this: IBAN: JO94CBJO0010000000000131000302"
	rec := post(h, in, false)
	if _, n := cloud.seen(); n != 0 {
		t.Fatal("CLOUD WAS CALLED WITH A SECRET")
	}
	sent, _ := local.seen()
	if !strings.Contains(sent, "JO94CBJO0010000000000131000302") || !strings.Contains(sent, "qwen-test") {
		t.Fatalf("local should get original text and local model name: %s", sent)
	}
	if rec.Header().Get("X-Antispy-Route") != "local" || reply(t, rec) != "local: "+in {
		t.Fatalf("bad local reply: %v %s", rec.Header(), rec.Body)
	}
}

func TestAPIKeyIsBlockedBeforeAnyModel(t *testing.T) {
	cloud, local := newMock("cloud"), newMock("local")
	t.Cleanup(cloud.Close)
	t.Cleanup(local.Close)
	cfg := DefaultConfig()
	cfg.CloudBaseURL, cfg.LocalBaseURL = cloud.URL+"/v1", local.URL+"/v1"
	cfg.Semantic = &SemanticConfig{Enabled: true, MinLen: 1}
	cfg.Classifier = &SemanticConfig{Enabled: true, MinLen: 1}
	log, _ := audit.New("")
	handler := New(cfg, log).Handler()
	const fixture = "AKIAIOSFODNN7EXAMPLE"
	prompt := "This is my API key: " + fixture

	for _, stream := range []bool{false, true} {
		reply := post(handler, prompt, stream)
		if reply.Code != 400 || reply.Header().Get("X-Antispy-Action") != "BLOCK" ||
			reply.Header().Get("X-Antispy-Route") != "none" || reply.Header().Get("X-Antispy-Entities") != "API_KEY=1" {
			t.Fatalf("stream=%v: got HTTP %d, headers %v", stream, reply.Code, reply.Header())
		}
		if strings.Contains(reply.Body.String(), fixture) {
			t.Fatal("block response echoed the key")
		}
	}

	body, _ := json.Marshal(map[string]string{"text": prompt})
	preview := httptest.NewRecorder()
	handler.ServeHTTP(preview, httptest.NewRequest("POST", "/api/scan", strings.NewReader(string(body))))
	var result struct {
		Action   string
		Route    string
		Semantic bool
	}
	if err := json.Unmarshal(preview.Body.Bytes(), &result); err != nil ||
		preview.Code != 200 || result.Action != "BLOCK" || result.Route != "none" || result.Semantic {
		t.Fatalf("unexpected preview: status %d, result %+v, error %v", preview.Code, result, err)
	}
	if strings.Contains(preview.Body.String(), fixture) {
		t.Fatal("scan preview echoed the key")
	}
	if _, n := cloud.seen(); n != 0 {
		t.Fatal("cloud model was called")
	}
	if _, n := local.seen(); n != 0 {
		t.Fatal("local model was called, including detection")
	}
}

func TestAPIKeyRetryDraftRequiresSeparateSend(t *testing.T) {
	handler, cloud, local := setup(t)
	const fixture = "AKIAIOSFODNN7EXAMPLE"
	prompt := "Troubleshoot HTTP 401 with api_key=" + fixture + "."
	payload, _ := json.Marshal(map[string]any{
		"model": "demo", "messages": []map[string]string{{"role": "user", "content": prompt}},
	})
	request := httptest.NewRequest("POST", "/v1/chat/completions", bytes.NewReader(payload))
	request.Header.Set("X-Antispy-Retry-Draft", "1")
	blocked := httptest.NewRecorder()
	handler.ServeHTTP(blocked, request)
	var result struct {
		Error struct {
			RetryDraft string `json:"retry_draft"`
		} `json:"error"`
	}
	want := "Troubleshoot HTTP 401 with api_key=[API_KEY_1]."
	if err := json.Unmarshal(blocked.Body.Bytes(), &result); err != nil ||
		blocked.Code != 400 || result.Error.RetryDraft != want {
		t.Fatalf("unexpected block response: HTTP %d, draft %q, error %v", blocked.Code, result.Error.RetryDraft, err)
	}
	if strings.Contains(blocked.Body.String(), fixture) {
		t.Fatal("block response echoed the key")
	}
	if _, calls := cloud.seen(); calls != 0 {
		t.Fatal("preparing the draft called the cloud")
	}
	if _, calls := local.seen(); calls != 0 {
		t.Fatal("preparing the draft called the local model")
	}

	resubmitted := post(handler, result.Error.RetryDraft, false)
	if resubmitted.Code != 200 || reply(t, resubmitted) != "cloud: "+want {
		t.Fatalf("retry did not send only the draft: HTTP %d, response %s", resubmitted.Code, resubmitted.Body)
	}
	if sent, calls := cloud.seen(); calls != 1 || strings.Contains(sent, fixture) || !strings.Contains(sent, "[API_KEY_1]") {
		t.Fatalf("unexpected retry payload or request count: %d", calls)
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
	rec := post(New(cfg, lg).Handler(), "IBAN: JO94CBJO0010000000000131000302", false)
	sent, _ := cloud.seen()
	if strings.Contains(sent, "JO94CBJO0010000000000131000302") || rec.Header().Get("X-Antispy-Action") != "REDACT" {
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
	in := "debug IBAN: JO94CBJO0010000000000131000302"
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
