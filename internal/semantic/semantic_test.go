package semantic

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gju-team/antispy/internal/detect"
)

// fakeModel replies with a fixed assistant message and records what it was sent.
type fakeModel struct {
	*httptest.Server
	calls   atomic.Int32
	lastReq atomic.Value // string
}

func newFake(t *testing.T, reply string, delay time.Duration, status int) *fakeModel {
	f := &fakeModel{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		f.lastReq.Store(string(b))
		time.Sleep(delay)
		if status != 0 && status != 200 {
			w.WriteHeader(status)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{
			map[string]any{"message": map[string]any{"role": "assistant", "content": reply}}}})
	}))
	t.Cleanup(f.Close)
	return f
}

func tier(f *fakeModel) *Tier { return New(Config{BaseURL: f.URL + "/v1", Model: "m"}) }

func TestFindsNamesAndOrgs(t *testing.T) {
	f := newFake(t, `{"entities":[{"text":"Sara Haddad","type":"PERSON"},{"text":"Petra Logistics LLC","type":"ORG"}]}`, 0, 0)
	text := "Email Sara Haddad at Petra Logistics LLC today"
	fs, err := tier(f).Find(context.Background(), text)
	if err != nil || len(fs) != 2 {
		t.Fatalf("err=%v fs=%v", err, fs)
	}
	if fs[0].Type != detect.TypePerson || text[fs[0].Start:fs[0].End] != "Sara Haddad" || fs[0].Value != "Sara Haddad" {
		t.Fatalf("bad person finding: %+v", fs[0])
	}
	if fs[1].Type != detect.TypeOrg || fs[1].Priority >= 30 {
		t.Fatalf("bad org finding / priority must be below the regex tiers: %+v", fs[1])
	}
}

// A model that hallucinates, or is talked into inventing entities, cannot
// create a redaction for text that is not there.
func TestInventedEntitiesAreDropped(t *testing.T) {
	f := newFake(t, `{"entities":[{"text":"Sara Haddad","type":"PERSON"},{"text":"Nobody Here","type":"PERSON"},{"text":"x","type":"PERSON"},{"text":"Sara Haddad","type":"SECRET"}]}`, 0, 0)
	fs, err := tier(f).Find(context.Background(), "Please thank Sara Haddad for the report")
	if err != nil || len(fs) != 1 || fs[0].Value != "Sara Haddad" {
		t.Fatalf("err=%v fs=%v", err, fs)
	}
}

func TestWordBoundary(t *testing.T) {
	f := newFake(t, `{"entities":[{"text":"Ali","type":"PERSON"}]}`, 0, 0)
	text := "Alibaba contacted Ali yesterday, then quality Alias"
	fs, _ := tier(f).Find(context.Background(), text)
	if len(fs) != 1 || fs[0].Start != strings.Index(text, "Ali yesterday") {
		t.Fatalf("only the standalone name must match: %v", fs)
	}
}

func TestArabicPrefixStillMatches(t *testing.T) {
	f := newFake(t, `{"entities":[{"text":"أحمد الخليل","type":"PERSON"}]}`, 0, 0)
	text := "اكتب رسالة لأحمد الخليل"
	fs, _ := tier(f).Find(context.Background(), text)
	if len(fs) != 1 || fs[0].Value != "أحمد الخليل" {
		t.Fatalf("got %v", fs)
	}
}

func TestEveryOccurrenceIsFound(t *testing.T) {
	f := newFake(t, `{"entities":[{"text":"Sara Haddad","type":"PERSON"}]}`, 0, 0)
	fs, _ := tier(f).Find(context.Background(), "Sara Haddad met Dina and then Sara Haddad left")
	if len(fs) != 2 {
		t.Fatalf("got %v", fs)
	}
}

func TestParseTolerance(t *testing.T) {
	cases := map[string]int{
		"```json\n{\"entities\":[{\"text\":\"Sara\",\"type\":\"PERSON\"}]}\n```":       1,
		"Sure! {\"entities\":[{\"text\":\"Sara\",\"type\":\"person\"}]} Hope it helps": 1,
		`{"entities":[]}`: 0,
		`{}`:              0,
	}
	for in, want := range cases {
		ents, err := parse(in)
		if err != nil || len(ents) != want {
			t.Errorf("%q: %v %v", in, ents, err)
		}
	}
	for _, bad := range []string{"", "no json here", `{"entities": "oops"}`, `{"entities":[`} {
		if _, err := parse(bad); err == nil {
			t.Errorf("%q should be an error", bad)
		}
	}
}

func TestCacheAvoidsSecondCall(t *testing.T) {
	f := newFake(t, `{"entities":[{"text":"Sara Haddad","type":"PERSON"}]}`, 0, 0)
	tr := tier(f)
	text := "Ask Sara Haddad about it"
	for i := 0; i < 3; i++ {
		if fs, err := tr.Find(context.Background(), text); err != nil || len(fs) != 1 {
			t.Fatalf("round %d: %v %v", i, fs, err)
		}
	}
	if f.calls.Load() != 1 {
		t.Fatalf("model called %d times, want 1", f.calls.Load())
	}
}

func TestCacheEvictsOldest(t *testing.T) {
	f := newFake(t, `{"entities":[]}`, 0, 0)
	tr := New(Config{BaseURL: f.URL + "/v1", Model: "m", CacheSize: 2})
	for _, s := range []string{"first text here", "second text here", "third text here", "first text here"} {
		tr.Find(context.Background(), s)
	}
	if f.calls.Load() != 4 {
		t.Fatalf("evicted entry should be asked again, calls=%d", f.calls.Load())
	}
}

func TestTimeoutAndErrorsAreReported(t *testing.T) {
	slow := newFake(t, `{"entities":[]}`, 300*time.Millisecond, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if fs, err := tier(slow).Find(ctx, "some long enough text"); err == nil || fs != nil {
		t.Fatalf("timeout must be an error, got %v %v", fs, err)
	}
	for _, f := range []*fakeModel{
		newFake(t, "", 0, 500),
		newFake(t, "not json at all", 0, 0),
	} {
		if _, err := tier(f).Find(context.Background(), "some long enough text"); err == nil {
			t.Fatal("expected an error")
		}
	}
	// a failed call must not be cached as "no names"
	bad := newFake(t, "garbage", 0, 0)
	tr := tier(bad)
	tr.Find(context.Background(), "some long enough text")
	tr.Find(context.Background(), "some long enough text")
	if bad.calls.Load() != 2 {
		t.Fatalf("errors must not be cached, calls=%d", bad.calls.Load())
	}
}

func TestShortTextSkipped(t *testing.T) {
	f := newFake(t, `{"entities":[]}`, 0, 0)
	if fs, err := tier(f).Find(context.Background(), "hi"); fs != nil || err != nil || f.calls.Load() != 0 {
		t.Fatal("short text must not reach the model")
	}
}

func TestRequestShapeAndClipping(t *testing.T) {
	f := newFake(t, `{"entities":[]}`, 0, 0)
	tr := New(Config{BaseURL: f.URL + "/v1", Model: "qwen-x", MaxBytes: 50})
	tr.Find(context.Background(), strings.Repeat("é", 100)) // multibyte: clip must not cut a rune
	var req struct {
		Model       string  `json:"model"`
		Temperature float64 `json:"temperature"`
		Messages    []struct{ Role, Content string }
	}
	if err := json.Unmarshal([]byte(f.lastReq.Load().(string)), &req); err != nil {
		t.Fatal(err)
	}
	if req.Model != "qwen-x" || req.Temperature != 0 || len(req.Messages) != 2 {
		t.Fatalf("bad request: %+v", req)
	}
	if !strings.Contains(req.Messages[0].Content, "privacy filter") {
		t.Fatal("system prompt missing")
	}
	user := req.Messages[1].Content
	if strings.Contains(user, "�") || len(user) > 50+len("TEXT:\n<<<\n\n>>>") {
		t.Fatalf("user text not clipped cleanly: %d bytes", len(user))
	}
}
