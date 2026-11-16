// Package normalize folds look-alike characters so detectors cannot be dodged
// with Arabic-Indic digits (٠٧٩١٢٣٤٥٦٧), full-width forms or invisible
// zero-width characters. Findings are mapped back to the ORIGINAL text, so
// redaction and restoration always work on exactly what the user typed.
package normalize

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Map translates byte offsets of the folded string back to the original.
type Map struct {
	start, end []int // per folded byte: span of the source character in the original
}

// Orig converts a folded half-open span [s, e) into the original span.
func (m *Map) Orig(s, e int) (int, int) {
	if e <= s {
		return m.start[s], m.start[s]
	}
	return m.start[s], m.end[e-1]
}

func fold(r rune) (rune, bool) {
	switch {
	case r >= 0x0660 && r <= 0x0669: // Arabic-Indic digits
		return '0' + (r - 0x0660), false
	case r >= 0x06F0 && r <= 0x06F9: // Extended Arabic-Indic (Persian/Urdu)
		return '0' + (r - 0x06F0), false
	case r >= 0xFF01 && r <= 0xFF5E: // full-width ASCII, including punctuation
		return r - 0xFEE0, false
	case r != ' ' && unicode.Is(unicode.Zs, r): // nonbreaking, thin and other horizontal spaces
		return ' ', false
	case r == 0x200E, r == 0x200F, r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
		return 0, true // PDF bidi direction controls; map findings back to the original text
	case r == 0x200B, r == 0x200C, r == 0x200D, r == 0x2060, r == 0xFEFF, r == 0x00AD:
		return 0, true // zero-width / soft hyphen: invisible, dropped
	}
	return r, false
}

// Fold returns the folded text and a Map. When nothing needs folding it returns
// the input unchanged and a nil Map (the common, allocation-free case).
func Fold(s string) (string, *Map) {
	need := false
	for i := 0; i < len(s); {
		r, w := utf8.DecodeRuneInString(s[i:])
		if r >= 0x80 {
			if o, drop := fold(r); drop || o != r {
				need = true
				break
			}
		}
		i += w
	}
	if !need {
		return s, nil
	}

	var b strings.Builder
	b.Grow(len(s))
	m := &Map{start: make([]int, 0, len(s)+1), end: make([]int, 0, len(s)+1)}
	for i := 0; i < len(s); {
		r, w := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && w == 1 { // invalid byte: keep as is
			b.WriteByte(s[i])
			m.start, m.end = append(m.start, i), append(m.end, i+1)
			i++
			continue
		}
		o, drop := fold(r)
		if !drop {
			n := utf8.RuneLen(o)
			b.WriteRune(o)
			for k := 0; k < n; k++ {
				m.start, m.end = append(m.start, i), append(m.end, i+w)
			}
		}
		i += w
	}
	// sentinel so Orig(len, len) is valid
	m.start, m.end = append(m.start, len(s)), append(m.end, len(s))
	return b.String(), m
}
