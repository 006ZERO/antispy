package vault

import (
	"strings"
	"testing"

	"github.com/gju-team/antispy/internal/detect"
)

func TestRedactRestoreRoundTrip(t *testing.T) {
	e := detect.New()
	in := "Mail ahmad@example.jo or ahmad@example.jo, call 0791234567."
	v := New()
	red := v.Redact(in, e.Scan(in))
	if strings.Contains(red, "ahmad@") || strings.Contains(red, "0791234567") {
		t.Fatalf("leak in redacted text: %q", red)
	}
	if strings.Count(red, "[EMAIL_1]") != 2 || v.Len() != 2 {
		t.Fatalf("same value must reuse one placeholder: %q (len %d)", red, v.Len())
	}
	if got := v.Restore(red); got != in {
		t.Fatalf("round trip failed: %q", got)
	}
}

func TestRestoreJSONEscapes(t *testing.T) {
	v := New()
	v.placeholder("PASSWORD", "pa\"ss\\word\nx")
	got := v.RestoreJSON(`{"content":"pw is [PASSWORD_1]"}`)
	want := `{"content":"pw is pa\"ss\\word\nx"}`
	if got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestStreamingRestorerSplitPlaceholders(t *testing.T) {
	v := New()
	v.placeholder("PHONE", "0791234567")
	// every possible split point of the placeholder must still restore
	full := "call [PHONE_1] now, ok [x] and [unclosed"
	want := "call 0791234567 now, ok [x] and [unclosed"
	for cut := 0; cut <= len(full); cut++ {
		r := NewRestorer(v)
		got := r.Push(full[:cut]) + r.Push(full[cut:]) + r.Flush()
		if got != want {
			t.Fatalf("cut %d: got %q want %q", cut, got, want)
		}
	}
	// one byte at a time
	r := NewRestorer(v)
	var b strings.Builder
	for i := 0; i < len(full); i++ {
		b.WriteString(r.Push(full[i : i+1]))
	}
	b.WriteString(r.Flush())
	if b.String() != want {
		t.Fatalf("byte-wise: got %q", b.String())
	}
}
