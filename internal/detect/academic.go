package detect

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Cover-page labels are useful evidence even without a local name model.
// Match values only; never redact the surrounding assignment or field labels.
var academicID = regexp.MustCompile(`(?im)(?:^|[^\pL\pN_])(?:student[ \t]*(?:id|number|no\.?|#)|university[ \t]*(?:id|number|no\.?)|uni[ \t]*id|registration[ \t]*(?:number|no\.?)|الرقم[ \t]+الجامعي|رقم[ \t]+(?:الطالب|الطالبة|القيد)|الرقم[ \t]+الطلابي)(?:[ \t]*(?:number|no\.?))?[ \t]*[:：=#-]?[ \t]*(?:\r?\n[ \t]*)?([A-Z0-9][A-Z0-9/-]{3,23})`)

const formNameLabel = `(?:student[ \t]+name|full[ \t]+name|applicant(?:'s)?[ \t]+name|name|submitted[ \t]+by|prepared[ \t]+by|اسم[ \t]+(?:الطالب|الطالبة|مقدم[ \t]+الطلب)|الاسم(?:[ \t]+الكامل)?)` + `(?:[ \t]*\([^\r\n)]{1,30}\))?`

var academicName = regexp.MustCompile(`(?im)(?:^|[\n\r\t])[ \t]*` + formNameLabel + `[ \t]*[:：=][ \t]*(?:\r?\n[ \t]*)?([^\r\n\t]+)`)

// Explicit identity labels in prose also provide evidence without an LLM.
var proseName = regexp.MustCompile(`(?i)(?:^|[^\pL\pN_])(?:customer(?:'s)?[ \t]+(?:account[ \t]+)?name|client(?:'s)?[ \t]+name|account[ \t]+(?:holder(?:'s)?[ \t]+name|owner(?:'s)?[ \t]+name|name)|my[ \t]+name|اسم[ \t]+(?:العميل|الزبون|صاحب[ \t]+الحساب)|اسمي)(?:[ \t]+(?:is|هو|هي)|[ \t]*[:：=])[ \t]*["']?([\pL\pM]+(?:['’\-][\pL\pM]+)*(?:[ \t]+[\pL\pM]+(?:['’\-][\pL\pM]+)*){0,7})`)
var nameClause = regexp.MustCompile(`(?i)[ \t]+(?:(?:and|but|or|و|ثم)[ \t]+|و(?:كلمة[ \t]+(?:المرور|السر)|رقم[ \t]+الهاتف))`)

// In an Arabic PDF table, a filled value is often to the LEFT of its label.
var tableName = regexp.MustCompile(`(?im)^[ \t]*([^\r\n]+?)[ \t]{2,}` + formNameLabel + `[ \t]*[:：=]?[ \t]*$`)
var tableID = regexp.MustCompile(`(?im)^[ \t]*([A-Z0-9][A-Z0-9/-]{3,23})[ \t]{2,}(?:student[ \t]*id|university[ \t]*id|الرقم[ \t]+الجامعي|رقم[ \t]+(?:الطالب|الطالبة|القيد))[ \t]*[:：=]?[ \t]*$`)

var shortAcademicID = regexp.MustCompile(`(?im)(?:^|[^\pL\pN_])[ \t]*(?:id|id[ \t]+number|الرقم)[ \t]*[:：=#][ \t]*(?:\r?\n[ \t]*)?([A-Z0-9][A-Z0-9/-]{3,23})`)
var academicContext = regexp.MustCompile(`(?i)assignment|university|student|اسم[ \t]+الطالب|واجب|جامعة|جامعي`)
var nextAcademicField = regexp.MustCompile(`(?i)[ \t]+(?:id(?:[ \t]+number)?|student[ \t]*(?:id|number|no)|university[ \t]*id|uni[ \t]*id|course|section|date|الرقم[ \t]+الجامعي|رقم[ \t]+الطالب|الشعبة|المادة)[ \t]*[:：=#]`)

func scanAcademic(text string) []Finding {
	var out []Finding
	matches := academicID.FindAllStringSubmatchIndex(text, -1)
	matches = append(matches, tableID.FindAllStringSubmatchIndex(text, -1)...)
	if academicContext.MatchString(text) {
		matches = append(matches, shortAcademicID.FindAllStringSubmatchIndex(text, -1)...)
	}
	for _, m := range matches {
		s, e := m[2], m[3]
		if hasDigit(text[s:e]) && boundaryOK(text, s, e) {
			out = append(out, Finding{Type: TypeStudentID, Start: s, End: e, Value: text[s:e], Priority: 65})
		}
	}
	nameMatches := academicName.FindAllStringSubmatchIndex(text, -1)
	nameMatches = append(nameMatches, proseName.FindAllStringSubmatchIndex(text, -1)...)
	nameMatches = append(nameMatches, tableName.FindAllStringSubmatchIndex(text, -1)...)
	for _, m := range nameMatches {
		s, e := m[2], m[3]
		value := text[s:e]
		if loc := nameClause.FindStringIndex(value); loc != nil {
			value = value[:loc[0]]
		}
		if loc := nextAcademicField.FindStringIndex(value); loc != nil {
			value = value[:loc[0]]
		}
		if loc := strings.Index(value, "  "); loc >= 0 {
			value = value[:loc]
		}
		value = strings.TrimSpace(value)
		if len([]rune(value)) < 2 || len(strings.Fields(value)) > 8 {
			continue
		}
		valid := true
		for _, r := range value {
			if !unicode.IsLetter(r) && !unicode.IsMark(r) && r != ' ' && r != '-' && r != '\'' && r != '’' && r != '.' {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		// Do not treat a following form label or a blank template as a name.
		lower := strings.ToLower(value)
		if lower == "unknown" || lower == "none" || strings.HasPrefix(lower, "not ") || lower == "student" || lower == "university" || lower == "student id" || lower == "student name" || lower == "full name" || lower == "your name" {
			continue
		}
		s += strings.Index(text[s:e], value)
		out = append(out, Finding{Type: TypePerson, Start: s, End: s + len(value), Value: value, Priority: 60})
	}
	// Repeat identified values wherever they recur in the submitted text.
	seeds := append([]Finding(nil), out...)
	for _, seed := range seeds {
		for offset := 0; offset < len(text); {
			loc := strings.Index(text[offset:], seed.Value)
			if loc < 0 {
				break
			}
			start := offset + loc
			end := start + len(seed.Value)
			left, right := true, true
			if start > 0 {
				r, _ := utf8.DecodeLastRuneInString(text[:start])
				left = !unicode.IsLetter(r) && !unicode.IsDigit(r)
			}
			if end < len(text) {
				r, _ := utf8.DecodeRuneInString(text[end:])
				right = !unicode.IsLetter(r) && !unicode.IsDigit(r)
			}
			if left && right {
				f := seed
				f.Start = start
				f.End = end
				out = append(out, f)
			}
			offset = end
		}
	}
	return out
}
