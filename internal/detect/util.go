package detect

import (
	"math"
	"regexp"
	"strings"
)

// Entity types emitted by the detectors. Policy rules refer to these names.
const (
	TypePrivateKey    = "PRIVATE_KEY"
	TypeAPIKey        = "API_KEY"
	TypePassword      = "PASSWORD"
	TypeNationalID    = "JO_NATIONAL_ID"
	TypeStudentID     = "STUDENT_ID"
	TypeStudentRecord = "STUDENT_RECORD"
	TypePassport      = "PASSPORT"
	TypePhone         = "PHONE"
	TypeEmail         = "EMAIL"
	TypeIBAN          = "IBAN"
	TypeCard          = "CREDIT_CARD"
	TypePerson        = "PERSON_NAME"
	TypeOrg           = "ORG_NAME"
	TypeSourceCode    = "SOURCE_CODE"
	TypeFinancialDoc  = "FINANCIAL_DOC"
	TypeLegalDoc      = "LEGAL_DOC"
	TypeHRRecord      = "HR_RECORD"
	TypeConfMarker    = "CONFIDENTIAL_MARKER"
)

func isWordByte(b byte) bool {
	return b == '_' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// boundaryOK reports whether text[s:e] is not glued to other letters/digits.
func boundaryOK(text string, s, e int) bool {
	if s > 0 && isWordByte(text[s-1]) {
		return false
	}
	if e < len(text) && isWordByte(text[e]) {
		return false
	}
	return true
}

// hasContext reports whether any keyword appears in the `window` bytes before pos.
func hasContext(text string, pos, window int, keywords []string) bool {
	from := pos - window
	if from < 0 {
		from = 0
	}
	before := strings.ToLower(text[from:pos])
	for _, k := range keywords {
		if strings.Contains(before, k) {
			return true
		}
	}
	return false
}

func shannon(s string) float64 {
	if s == "" {
		return 0
	}
	freq := map[rune]float64{}
	n := 0.0
	for _, r := range s {
		freq[r]++
		n++
	}
	h := 0.0
	for _, c := range freq {
		p := c / n
		h -= p * math.Log2(p)
	}
	return h
}

func digitsOnly(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func luhn(digits string) bool {
	sum, alt := 0, false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return len(digits) > 0 && sum%10 == 0
}

// ibanValid implements the ISO 13616 mod-97 check.
func ibanValid(s string) bool {
	s = strings.ToUpper(strings.ReplaceAll(s, " ", ""))
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	s = s[4:] + s[:4]
	rem := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			rem = (rem*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			rem = (rem*100 + int(c-'A') + 10) % 97
		default:
			return false
		}
	}
	return rem == 1
}

func hasDigit(s string) bool { return strings.ContainsAny(s, "0123456789") }
func hasLetter(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') })
}
func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// findAll runs re over text and turns accepted matches into Findings.
func findAll(text string, re *regexp.Regexp, typ string, prio int, accept func(s, e int) bool) []Finding {
	var out []Finding
	for _, m := range re.FindAllStringIndex(text, -1) {
		s, e := m[0], m[1]
		if accept != nil && !accept(s, e) {
			continue
		}
		out = append(out, Finding{Type: typ, Start: s, End: e, Value: text[s:e], Priority: prio})
	}
	return out
}
