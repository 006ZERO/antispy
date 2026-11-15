package detect

import (
	"regexp"
	"strings"
)

// ---------- Jordanian national ID and passports ----------

var (
	reTenDigits = regexp.MustCompile(`\d{10}`)
	rePassport  = regexp.MustCompile(`\b[A-Z0-9]{7,9}\b`)

	idContext = []string{
		"national id", "national no", "national number", "national identity",
		"id number", "id no", "id card", "identity number",
		"الرقم الوطني", "رقم وطني", "الرقم القومي", "رقم الهوية", "الهوية",
	}
	passportContext = []string{"passport", "جواز"}
)

func scanIDs(text string) []Finding {
	var out []Finding

	// Jordanian national number: 10 digits. With a keyword nearby it is
	// accepted outright; without one only the "9xxxxxxxxx" shape is accepted
	// (heuristic - tune against real data before production use).
	out = append(out, findAll(text, reTenDigits, TypeNationalID, 55, func(s, e int) bool {
		// national numbers never start with 0 (that would be a local phone number)
		if !boundaryOK(text, s, e) || text[s] == '0' {
			return false
		}
		return hasContext(text, s, 60, idContext) || text[s] == '9'
	})...)

	// Passport numbers are only flagged next to the word "passport".
	out = append(out, findAll(text, rePassport, TypePassport, 55, func(s, e int) bool {
		return hasDigit(text[s:e]) && hasContext(text, s, 50, passportContext)
	})...)
	return out
}

// ---------- phone numbers and e-mail ----------

var (
	reEmail   = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	rePhoneJO = regexp.MustCompile(`(?:(?:\+|00)962[\s\-]?|0)7[789][\s\-]?\d{3}[\s\-]?\d{4}`)
	rePhoneIn = regexp.MustCompile(`\+\d{1,3}(?:[\s\-.]?\(?\d{1,4}\)?){2,5}`)
	// A contact label is evidence even when the visitor types an extra digit
	// or omits a country code. Capture the number without replacing the label.
	reLabeledPhone = regexp.MustCompile(`(?i)(?:^|[^\pL\pN_])(?:` +
		`my[ \t]+number|(?:phone|mobile|cell|telephone|whatsapp)(?:[ \t]+(?:number|no))?|` +
		`(?:call|text|reach|contact|whatsapp)[ \t]+me[ \t]+(?:at|on)|` +
		`رقمي|رقم[ \t]+(?:الهاتف|هاتفي|الجوال|جوالي|الموبايل|موبايلي|الواتساب|واتساب|واتس[ \t]+آب))` +
		`(?:[ \t]+is|[ \t]+هو)?[ \t]*[:=.]?[ \t]*(?:\r?\n[ \t]*)?` +
		`(\+?\(?[0-9](?:[ \t().-]{0,3}[0-9]){6,17}\)?)`)
)

func scanContact(text string) []Finding {
	var out []Finding
	out = append(out, findAll(text, reEmail, TypeEmail, 40, nil)...)
	out = append(out, findAll(text, rePhoneJO, TypePhone, 40, func(s, e int) bool {
		if text[s] == '+' {
			s++
		}
		return boundaryOK(text, s, e)
	})...)
	out = append(out, findAll(text, rePhoneIn, TypePhone, 39, func(s, e int) bool {
		n := len(digitsOnly(text[s:e]))
		return n >= 8 && n <= 15 && boundaryOK(text, s+1, e)
	})...)
	for _, match := range reLabeledPhone.FindAllStringSubmatchIndex(text, -1) {
		start, end := match[2], match[3]
		if boundaryOK(text, start, end) {
			out = append(out, Finding{Type: TypePhone, Start: start, End: end, Value: text[start:end], Priority: 45})
		}
	}
	return out
}

// ---------- IBAN and payment cards ----------

var (
	reIBAN = regexp.MustCompile(`\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,4})?\b`)
	reCard = regexp.MustCompile(`\b(?:\d[ \-]?){12,18}\d\b`)
)

func scanFinancial(text string) []Finding {
	var out []Finding
	out = append(out, findAll(text, reIBAN, TypeIBAN, 60, func(s, e int) bool {
		return ibanValid(text[s:e])
	})...)
	out = append(out, findAll(text, reCard, TypeCard, 60, func(s, e int) bool {
		d := digitsOnly(text[s:e])
		return len(d) >= 13 && len(d) <= 19 && luhn(d) && !strings.HasPrefix(d, "0")
	})...)
	return out
}
