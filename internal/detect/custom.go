package detect

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// CustomRule is a company-defined detector, loaded from the config:
//
//	{"type": "PROJECT_NAME", "terms": ["Falcon-X", "Project Atlas"]}
//	{"type": "INTERNAL_URL", "patterns": ["https?://[a-z0-9.-]+\\.corp\\.example\\.com\\S*"]}
//	{"type": "ACME_RESTRICTED", "flag": true, "terms": ["Acme Restricted"]}
//
// Terms match case-insensitively as whole words. Patterns are regular
// expressions (add (?i) yourself for case-insensitive).
type CustomRule struct {
	Type     string   `json:"type"`
	Terms    []string `json:"terms,omitempty"`
	Patterns []string `json:"patterns,omitempty"`
	// Flag makes a match mark the WHOLE prompt (document-level) instead of
	// just the matched text. Use it for markers such as "internal use only".
	// Flagged prompts are kept on the local model.
	Flag bool `json:"flag,omitempty"`
}

// customPriority sits above the semantic tier (20) and below the structured
// detectors for secrets and IDs.
const customPriority = 45

var reTypeName = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,39}$`)

// builtinMarkers are phrases that label a document as not for outside eyes.
// They are deliberately specific ("confidential" alone would fire on every
// question about confidentiality). Companies add their own via custom_rules.
var builtinMarkers = []CustomRule{{
	Type: TypeConfMarker,
	Flag: true,
	Terms: []string{
		"internal use only", "for internal use", "strictly confidential", "company confidential",
		"confidential and proprietary", "proprietary and confidential", "do not distribute",
		"not for distribution", "not for external", "under nda",
		"سري للغاية", "سري جدا", "للاستخدام الداخلي", "ممنوع التداول",
	},
}}

func compileRule(r CustomRule) (detector, error) {
	if !reTypeName.MatchString(r.Type) {
		return nil, fmt.Errorf("custom rule type %q must be UPPER_CASE letters, digits and underscores (2-40 chars)", r.Type)
	}
	if len(r.Terms)+len(r.Patterns) == 0 {
		return nil, fmt.Errorf("custom rule %s needs at least one term or pattern", r.Type)
	}
	var res []*regexp.Regexp
	var isTerm []bool
	for _, t := range r.Terms {
		t = strings.TrimSpace(t)
		if utf8.RuneCountInString(t) < 2 {
			return nil, fmt.Errorf("custom rule %s: term %q is too short", r.Type, t)
		}
		res = append(res, regexp.MustCompile("(?i)"+regexp.QuoteMeta(t)))
		isTerm = append(isTerm, true)
	}
	for _, p := range r.Patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("custom rule %s: bad pattern %q: %v", r.Type, p, err)
		}
		if re.MatchString("") {
			return nil, fmt.Errorf("custom rule %s: pattern %q matches empty text", r.Type, p)
		}
		res = append(res, re)
		isTerm = append(isTerm, false)
	}
	typ, flag := r.Type, r.Flag
	return func(text string) []Finding {
		var out []Finding
		for i, re := range res {
			for _, m := range re.FindAllStringIndex(text, -1) {
				s, e := m[0], m[1]
				if isTerm[i] && !boundaryOK(text, s, e) {
					continue
				}
				if flag {
					return []Finding{{Type: typ, Flag: true, Priority: customPriority}}
				}
				out = append(out, Finding{Type: typ, Start: s, End: e, Value: text[s:e], Priority: customPriority})
			}
		}
		return out
	}, nil
}
