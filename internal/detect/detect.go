// Package detect finds sensitive entities (secrets, national IDs, phone
// numbers, ...) in free text using cheap, deterministic rules: regexes,
// checksums, context keywords, entropy, and company-defined terms. No ML, no
// network.
package detect

import (
	"sort"

	"github.com/gju-team/antispy/internal/normalize"
)

// Finding is one sensitive item inside a text. Value is never serialised.
type Finding struct {
	Type     string `json:"type"`
	Start    int    `json:"start"` // byte offset, inclusive (0 for flags)
	End      int    `json:"end"`   // byte offset, exclusive (0 for flags)
	Value    string `json:"-"`
	Priority int    `json:"-"`
	// Flag marks a DOCUMENT-LEVEL finding: "this prompt is source code",
	// "this prompt is a contract". It has no span, so it cannot be redacted;
	// the only honest responses are to keep the whole prompt on the local
	// model or to block it. The policy enforces that.
	Flag bool `json:"flag,omitempty"`
}

type detector func(text string) []Finding

// Engine runs all detectors and resolves overlaps.
type Engine struct {
	detectors []detector
	flags     map[string]bool
}

// Options tunes the engine. The zero value gives the defaults.
type Options struct {
	CodeMinLines int  // consecutive code-like lines needed to call a prompt "source code" (default 5)
	DisableCode  bool // turn the code detector off
	// Custom are company-defined rules (project names, internal URLs, markers).
	Custom []CustomRule
}

// New returns an Engine with the built-in detectors and default options.
func New() *Engine {
	e, err := NewWithOptions(Options{})
	if err != nil {
		panic(err) // the built-in rules are fixed, so this cannot happen
	}
	return e
}

// NewWithOptions builds an Engine, validating every custom rule.
func NewWithOptions(o Options) (*Engine, error) {
	e := &Engine{
		detectors: []detector{scanSecrets, scanIDs, scanContact, scanFinancial, scanAcademic, scanStudentRecord},
		flags:     map[string]bool{},
	}
	rules := append(append([]CustomRule{}, builtinMarkers...), o.Custom...)
	for _, r := range rules {
		d, err := compileRule(r)
		if err != nil {
			return nil, err
		}
		e.detectors = append(e.detectors, d)
		if r.Flag {
			e.flags[r.Type] = true
		}
	}
	if !o.DisableCode {
		min := o.CodeMinLines
		if min <= 0 {
			min = 5
		}
		e.detectors = append(e.detectors, codeDetector(min))
	}
	// document classes the semantic tier can report are document-level too
	for _, t := range []string{TypeStudentRecord, TypeSourceCode, TypeFinancialDoc, TypeLegalDoc, TypeHRRecord} {
		e.flags[t] = true
	}
	return e, nil
}

// IsFlag reports whether typ is a document-level type.
func (e *Engine) IsFlag(typ string) bool { return e.flags[typ] }

// FlagTypes returns a copy of the set of document-level types.
func (e *Engine) FlagTypes() map[string]bool {
	out := make(map[string]bool, len(e.flags))
	for k, v := range e.flags {
		out[k] = v
	}
	return out
}

// Scan returns findings: document-level flags first (sorted by type), then
// non-overlapping spans ordered by position. Offsets and Value always refer to
// the ORIGINAL text, even though detection runs on a folded copy (Arabic
// digits, zero-width characters, full-width forms).
func (e *Engine) Scan(text string) []Finding {
	norm, m := normalize.Fold(text)
	var all []Finding
	for _, d := range e.detectors {
		all = append(all, d(norm)...)
	}
	fs := resolve(all)
	if m == nil {
		return fs
	}
	for i := range fs {
		if fs[i].Flag {
			continue
		}
		s, en := m.Orig(fs[i].Start, fs[i].End)
		fs[i].Start, fs[i].End, fs[i].Value = s, en, text[s:en]
	}
	return fs
}

// Merge combines findings from different tiers (for example the semantic tier)
// and resolves overlaps with the usual priority rules.
func Merge(parts ...[]Finding) []Finding {
	var all []Finding
	for _, p := range parts {
		all = append(all, p...)
	}
	return resolve(all)
}

// resolve keeps the highest-priority (then longest) span wherever spans
// overlap. Flags have no span, so they never overlap: one per type is kept.
func resolve(all []Finding) []Finding {
	var spans, flags []Finding
	seen := map[string]bool{}
	for _, f := range all {
		if f.Flag {
			if !seen[f.Type] {
				seen[f.Type] = true
				flags = append(flags, f)
			}
			continue
		}
		spans = append(spans, f)
	}
	sort.Slice(flags, func(i, j int) bool { return flags[i].Type < flags[j].Type })

	sort.SliceStable(spans, func(i, j int) bool {
		if spans[i].Priority != spans[j].Priority {
			return spans[i].Priority > spans[j].Priority
		}
		return spans[i].End-spans[i].Start > spans[j].End-spans[j].Start
	})
	var kept []Finding
	for _, f := range spans {
		overlap := false
		for _, k := range kept {
			if f.Start < k.End && k.Start < f.End {
				overlap = true
				break
			}
		}
		if !overlap {
			kept = append(kept, f)
		}
	}
	sort.Slice(kept, func(i, j int) bool { return kept[i].Start < kept[j].Start })
	return append(flags, kept...)
}
