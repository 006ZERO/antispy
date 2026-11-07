package outscan

import (
	"strings"
	"testing"

	"github.com/gju-team/antispy/internal/detect"
	"github.com/gju-team/antispy/internal/policy"
)

func scanner() *Scanner { return New(detect.New(), policy.DefaultOutput()) }

func TestDisabledReturnsNil(t *testing.T) {
	if New(detect.New(), policy.Output{Enabled: false}) != nil {
		t.Fatal("disabled policy must give a nil scanner")
	}
}

func TestTextRedactsAndBlocks(t *testing.T) {
	s := scanner()
	r := s.Text("use key AKIAIOSFODNN7EXAMPLE and mail a@b.jo")
	if r.Text != "use key [REDACTED_API_KEY] and mail a@b.jo" || !r.Changed || r.Counts["API_KEY"] != 1 {
		t.Fatalf("got %+v", r)
	}
	if r := s.Text("-----BEGIN RSA PRIVATE KEY-----\nabc"); !r.Blocked || r.BlockedType != "PRIVATE_KEY" {
		t.Fatalf("want block, got %+v", r)
	}
	if r := s.Text("totally fine reply"); r.Changed || r.Blocked || r.Counts != nil {
		t.Fatalf("clean text changed: %+v", r)
	}
}

// Feeding a reply in tiny chunks must give exactly the same result as scanning
// it whole, and no fragment of the secret may ever be emitted.
func TestStreamMatchesWholeAtEveryChunkSize(t *testing.T) {
	filler := strings.Repeat("lorem ipsum dolor sit amet ", 30) // > window
	reply := filler + "key AKIAIOSFODNN7EXAMPLE end " + filler + "ghp_abcdefghijklmnopqrstuvwxyz0123456789 done"
	want := scanner().Text(reply).Text
	for _, size := range []int{1, 2, 3, 5, 7, 16, 100, 1000} {
		st := scanner().NewStream()
		var got strings.Builder
		for i := 0; i < len(reply); i += size {
			out, r := st.Push(reply[i:min(i+size, len(reply))])
			if r.Blocked {
				t.Fatalf("size %d: unexpected block", size)
			}
			got.WriteString(out)
			if strings.Contains(got.String(), "AKIA") || strings.Contains(got.String(), "ghp_") {
				t.Fatalf("size %d: secret fragment leaked: %q", size, got.String()[max(0, got.Len()-80):])
			}
		}
		tail, _ := st.Flush()
		got.WriteString(tail)
		if got.String() != want {
			t.Fatalf("size %d: stream result differs from whole-text result", size)
		}
	}
}

func TestStreamBlocksBeforeEmittingTheKey(t *testing.T) {
	reply := strings.Repeat("x ", 400) + "-----BEGIN RSA PRIVATE KEY-----\nMIIabc"
	st := scanner().NewStream()
	var got strings.Builder
	blocked := false
	for i := 0; i < len(reply) && !blocked; i += 3 {
		out, r := st.Push(reply[i:min(i+3, len(reply))])
		got.WriteString(out)
		blocked = r.Blocked
	}
	if !blocked {
		t.Fatal("stream was never blocked")
	}
	if strings.Contains(got.String(), "PRIVATE") || strings.Contains(got.String(), "BEGIN") {
		t.Fatalf("key header was emitted: %q", got.String())
	}
}

func TestMultibyteSafe(t *testing.T) {
	reply := strings.Repeat("مرحبا بالعالم ", 60) + "AKIAIOSFODNN7EXAMPLE"
	st := scanner().NewStream()
	var got strings.Builder
	for i := 0; i < len(reply); i++ { // byte at a time, splits runes
		out, _ := st.Push(reply[i : i+1])
		got.WriteString(out)
	}
	tail, _ := st.Flush()
	got.WriteString(tail)
	if !strings.HasSuffix(got.String(), "[REDACTED_API_KEY]") || strings.Contains(got.String(), "�") {
		t.Fatalf("bad multibyte handling: %q", got.String()[max(0, got.Len()-60):])
	}
}
