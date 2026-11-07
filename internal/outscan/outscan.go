// Package outscan inspects what the MODEL says back, before the user sees it.
//
// It runs BEFORE placeholders are restored. If it ran after, the real phone
// numbers and IDs we had just put back would be flagged as if the model had
// produced them.
package outscan

import (
	"strings"
	"unicode/utf8"

	"github.com/gju-team/antispy/internal/detect"
	"github.com/gju-team/antispy/internal/policy"
)

// window is how many trailing bytes a stream holds back, so a secret that is
// split across chunks (even a ~200 char JWT) is seen whole before any of it is
// emitted. It adds roughly 60 tokens of latency at the very end of a reply.
const window = 256

type Scanner struct {
	det *detect.Engine
	pol policy.Output
}

// New returns nil when output scanning is disabled in the policy.
func New(det *detect.Engine, pol policy.Output) *Scanner {
	if !pol.Enabled {
		return nil
	}
	return &Scanner{det: det, pol: pol}
}

// Result describes what was done to a piece of reply text.
type Result struct {
	Text        string
	Counts      map[string]int // only findings whose action is not ALLOW
	Changed     bool
	Blocked     bool
	BlockedType string
}

func (s *Scanner) apply(text string, fs []detect.Finding) (string, map[string]int, string) {
	var b strings.Builder
	var counts map[string]int
	blocked, last := "", 0
	for _, f := range fs {
		if f.Flag { // document-level: nothing to replace in a reply
			continue
		}
		act := s.pol.ActionFor(f.Type)
		if act == policy.Allow {
			continue
		}
		if counts == nil {
			counts = map[string]int{}
		}
		counts[f.Type]++
		if act == policy.Block {
			if blocked == "" {
				blocked = f.Type
			}
			continue
		}
		if f.Start < last || f.End > len(text) {
			continue
		}
		b.WriteString(text[last:f.Start])
		b.WriteString("[REDACTED_" + f.Type + "]")
		last = f.End
	}
	b.WriteString(text[last:])
	return b.String(), counts, blocked
}

// Text scans a complete (non-streaming) reply.
func (s *Scanner) Text(text string) Result {
	out, counts, blocked := s.apply(text, s.det.Scan(text))
	return Result{Text: out, Counts: counts, Changed: out != text, Blocked: blocked != "", BlockedType: blocked}
}

// Stream scans a reply that arrives in chunks.
type Stream struct {
	s   *Scanner
	buf string
}

func (s *Scanner) NewStream() *Stream { return &Stream{s: s} }

// Push adds a chunk and returns the text that is safe to emit now.
func (st *Stream) Push(chunk string) (string, Result) {
	st.buf += chunk
	return st.drain(false)
}

// Flush returns everything still held back; call it when the reply ends.
func (st *Stream) Flush() (string, Result) { return st.drain(true) }

func (st *Stream) drain(final bool) (string, Result) {
	fs := st.s.det.Scan(st.buf)

	// A BLOCK-type finding anywhere in the buffer (even in the held-back tail)
	// stops the reply immediately, before any of it has been emitted.
	for _, f := range fs {
		if !f.Flag && st.s.pol.ActionFor(f.Type) == policy.Block {
			st.buf = ""
			return "", Result{Blocked: true, BlockedType: f.Type, Counts: map[string]int{f.Type: 1}}
		}
	}

	cut := len(st.buf)
	if !final {
		cut = len(st.buf) - window
		if cut < 0 {
			cut = 0
		}
		for cut > 0 && cut < len(st.buf) && !utf8.RuneStart(st.buf[cut]) {
			cut--
		}
		for _, f := range fs { // never cut through a finding
			if f.Start < cut && f.End > cut {
				cut = f.Start
			}
		}
	}

	var head []detect.Finding
	for _, f := range fs {
		if f.End <= cut {
			head = append(head, f)
		}
	}
	out, counts, _ := st.s.apply(st.buf[:cut], head)
	st.buf = st.buf[cut:]
	return out, Result{Counts: counts, Changed: counts != nil}
}
