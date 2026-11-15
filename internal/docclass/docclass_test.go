package docclass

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
	"unicode/utf8"

	"github.com/gju-team/antispy/internal/detect"
)

func fake(t *testing.T, reply string, calls *int32, delay time.Duration) *Tier {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(calls, 1)
		io.Copy(io.Discard, r.Body)
		time.Sleep(delay)
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{
			map[string]any{"message": map[string]any{"content": reply}}}})
	}))
	t.Cleanup(srv.Close)
	return New(Config{BaseURL: srv.URL, Model: "m"})
}

var long = strings.Repeat("some pasted company text ", 8)

func TestLabelsMapToFlags(t *testing.T) {
	want := map[string]string{
		"SOURCE_CODE": detect.TypeSourceCode, "FINANCIAL_DOC": detect.TypeFinancialDoc,
		"LEGAL_DOC": detect.TypeLegalDoc, "HR_RECORD": detect.TypeHRRecord,
	}
	for label, typ := range want {
		var n int32
		fs, err := fake(t, `{"class":"`+label+`"}`, &n, 0).Classify(context.Background(), long)
		if err != nil || len(fs) != 1 || fs[0].Type != typ || !fs[0].Flag {
			t.Errorf("%s -> %+v %v", label, fs, err)
		}
	}
}

func TestNoneAddsNoFinding(t *testing.T) {
	var n int32
	fs, err := fake(t, `{"class":"NONE"}`, &n, 0).Classify(context.Background(), long)
	if err != nil || len(fs) != 0 {
		t.Errorf("NONE -> %+v %v", fs, err)
	}
}

func TestUnknownOrMissingLabelsAreErrors(t *testing.T) {
	for _, reply := range []string{`{"class":"TOP_SECRET"}`, `{"class":""}`, `{"x":1}`} {
		var n int32
		fs, err := fake(t, reply, &n, 0).Classify(context.Background(), long)
		if err == nil || len(fs) != 0 {
			t.Errorf("%q -> %+v %v", reply, fs, err)
		}
	}
}

func TestFencedReplyIsParsed(t *testing.T) {
	var n int32
	fs, _ := fake(t, "Sure!\n```json\n{\"class\": \"legal_doc\"}\n```", &n, 0).Classify(context.Background(), long)
	if len(fs) != 1 || fs[0].Type != detect.TypeLegalDoc {
		t.Fatalf("%+v", fs)
	}
}

func TestShortTextSkippedAndCached(t *testing.T) {
	var n int32
	tier := fake(t, `{"class":"LEGAL_DOC"}`, &n, 0)
	if fs, _ := tier.Classify(context.Background(), "hi"); len(fs) != 0 || n != 0 {
		t.Fatal("short text should not call the model")
	}
	tier.Classify(context.Background(), long)
	tier.Classify(context.Background(), long)
	if n != 1 {
		t.Fatalf("second call should hit the cache, calls=%d", n)
	}
}

func TestErrorsAreReturnedAndNotCached(t *testing.T) {
	var n int32
	tier := fake(t, "not json at all", &n, 0)
	if _, err := tier.Classify(context.Background(), long); err == nil {
		t.Fatal("bad reply should error")
	}
	tier.Classify(context.Background(), long)
	if n != 2 {
		t.Fatalf("errors must not be cached, calls=%d", n)
	}
	var m int32
	slow := fake(t, `{"class":"NONE"}`, &m, 300*time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := slow.Classify(ctx, long); err == nil {
		t.Fatal("timeout should error")
	}
	if _, err := New(Config{BaseURL: "http://127.0.0.1:1"}).Classify(context.Background(), long); err == nil {
		t.Fatal("down server should error")
	}
}

func TestRequestShape(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&got)
		w.Write([]byte(`{"choices":[{"message":{"content":"{\"class\":\"NONE\"}"}}]}`))
	}))
	defer srv.Close()
	New(Config{BaseURL: srv.URL, Model: "qwen2.5:7b", MaxBytes: 100}).Classify(context.Background(), strings.Repeat("é", 200))
	msgs := got["messages"].([]any)
	user := msgs[1].(map[string]any)["content"].(string)
	if got["model"] != "qwen2.5:7b" || got["temperature"].(float64) != 0 || len(user) > 200 {
		t.Fatalf("bad request: %v", got)
	}
}

func TestDocumentBuriedInLongTextIsFound(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		b, _ := io.ReadAll(r.Body)
		label := "NONE"
		if strings.Contains(string(b), "NEEDLE") {
			label = "HR_RECORD"
		}
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{
			map[string]any{"message": map[string]any{"content": `{"class":"` + label + `"}`}}}})
	}))
	defer srv.Close()
	filler := strings.Repeat("harmless filler text. ", 1000) // ~22 KB
	for name, pos := range map[string]int{"start": 0, "middle": 10000, "end": len(filler)} {
		text := filler[:pos] + " NEEDLE " + filler[pos:]
		tier := New(Config{BaseURL: srv.URL, Model: "m"})
		atomic.StoreInt32(&calls, 0)
		fs, err := tier.Classify(context.Background(), text)
		if err != nil || len(fs) != 1 {
			t.Errorf("%s: needle not found: %v %v", name, fs, err)
		}
		if calls > maxWindows {
			t.Errorf("%s: %d model calls, limit is %d", name, calls, maxWindows)
		}
	}
	// a clean long text costs at most maxWindows calls and is not flagged
	atomic.StoreInt32(&calls, 0)
	if fs, _ := New(Config{BaseURL: srv.URL}).Classify(context.Background(), filler); len(fs) != 0 || calls != maxWindows {
		t.Errorf("clean long text: flags=%v calls=%d", fs, calls)
	}
}

func TestWindowsAreRuneSafe(t *testing.T) {
	text := strings.Repeat("é", 5000)
	for _, w := range windows(text, 999) {
		if !utf8.ValidString(w) {
			t.Fatal("window cut through a character")
		}
	}
}
