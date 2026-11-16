// Package vault swaps sensitive values for placeholders and back again.
// The mapping lives in memory for the lifetime of one request and is never
// written to disk or logs.
package vault

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"strings"

	"github.com/gju-team/antispy/internal/detect"
)

type Vault struct {
	byPH     map[string]string // "[PHONE_1]" -> real value
	byVal    map[string]string // type+value -> "[PHONE_1]"
	counters map[string]int
	next     map[string]int
	reserved map[string]bool
	order    []string
}

var placeholderPattern = regexp.MustCompile(`\[[A-Z][A-Z0-9_]*_[0-9]+\]`)

func New(texts ...string) *Vault {
	v := &Vault{
		byPH: map[string]string{}, byVal: map[string]string{},
		counters: map[string]int{}, next: map[string]int{}, reserved: map[string]bool{},
	}
	for _, text := range texts {
		for _, token := range placeholderPattern.FindAllString(text, -1) {
			v.reserved[token] = true
		}
	}
	return v
}

func (v *Vault) Len() int { return len(v.byPH) }

// PlaceholderCounts reports distinct placeholders by entity type.
func (v *Vault) PlaceholderCounts() map[string]int { return maps.Clone(v.counters) }

func (v *Vault) placeholder(typ, val string) string {
	key := typ + "\x00" + val
	if ph, ok := v.byVal[key]; ok {
		return ph // same value -> same placeholder, so the model can reason about it
	}
	var ph string
	for {
		v.next[typ]++
		ph = fmt.Sprintf("[%s_%d]", typ, v.next[typ])
		if !v.reserved[ph] {
			break
		}
	}
	v.counters[typ]++
	v.byVal[key] = ph
	v.byPH[ph] = val
	v.order = append(v.order, ph)
	return ph
}

// Redact replaces every finding (non-overlapping, sorted by Start) in text.
func (v *Vault) Redact(text string, fs []detect.Finding) string {
	if len(fs) == 0 {
		return text
	}
	var b strings.Builder
	last := 0
	for _, f := range fs {
		if f.Flag || f.Start < last || f.End > len(text) {
			continue
		}
		b.WriteString(text[last:f.Start])
		b.WriteString(v.placeholder(f.Type, f.Value))
		last = f.End
	}
	b.WriteString(text[last:])
	return b.String()
}

func (v *Vault) replacer(escape bool) *strings.Replacer {
	pairs := make([]string, 0, len(v.order)*2)
	for _, ph := range v.order {
		val := v.byPH[ph]
		if escape {
			b, _ := json.Marshal(val)
			val = string(b[1 : len(b)-1]) // JSON-escaped, without the quotes
		}
		pairs = append(pairs, ph, val)
	}
	return strings.NewReplacer(pairs...)
}

// Restore puts real values back into plain text.
func (v *Vault) Restore(s string) string {
	if v == nil || len(v.order) == 0 {
		return s
	}
	return v.replacer(false).Replace(s)
}

// RestoreJSON restores values inside a raw JSON document, escaping them so the
// document stays valid (quotes, newlines, backslashes in the original value).
func (v *Vault) RestoreJSON(s string) string {
	if v == nil || len(v.order) == 0 {
		return s
	}
	return v.replacer(true).Replace(s)
}

// maxPlaceholder bounds how much text the streaming restorer will hold back
// while waiting for a closing bracket.
const maxPlaceholder = 48

// Restorer restores placeholders in a stream of text chunks, even when a
// placeholder is split across chunks ("[PHO" + "NE_1]").
type Restorer struct {
	v   *Vault
	buf string
}

func NewRestorer(v *Vault) *Restorer { return &Restorer{v: v} }

// Push takes the next chunk and returns the text that is safe to emit now.
func (r *Restorer) Push(chunk string) string {
	s := r.buf + chunk
	r.buf = ""
	if i := strings.LastIndexByte(s, '['); i >= 0 && !strings.Contains(s[i:], "]") && len(s)-i <= maxPlaceholder {
		r.buf = s[i:]
		s = s[:i]
	}
	return r.v.Restore(s)
}

// Flush returns whatever is still held back; call it when the stream ends.
func (r *Restorer) Flush() string {
	s := r.buf
	r.buf = ""
	return r.v.Restore(s)
}
