package detect

import (
	"regexp"
	"strings"
	"unicode"
)

// Require both a form title and identity fields. Discussion of registration
// alone must not be classified as an actual student-record form.
var studentFormTitle = regexp.MustCompile(`(?i)(?:طلب\s+(?:تحويل\s+مسار\s+الخطة\s+الدراسية|تغيير\s+(?:المسار|التخصص)|تسجيل)|(?:student\s+registration|(?:study\s+plan\s+)?(?:track|major)[ -]change|change\s+(?:of\s+)?(?:study\s+plan\s+)?track)\s+(?:request\s+)?form)`)
var studentNameField = regexp.MustCompile(`(?i)(?:اسم\s+الطالب|اسم\s+الطالبة|student\s+name|full\s+name|(?:^|\n)\s*name\s*:)`)
var studentIDField = regexp.MustCompile(`(?i)(?:الرقم\s+الجامعي|رقم\s+(?:الطالب|الطالبة)|(?:student|university)\s*(?:id|number)|(?:^|\s)id\s*:)`)

func scanStudentRecord(text string) []Finding {
	// PDF extraction often inserts bidi formatting around Arabic labels.
	// These comparisons create no spans; original text stays untouched.
	plain := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, text)
	if studentFormTitle.MatchString(plain) && studentNameField.MatchString(plain) && studentIDField.MatchString(plain) {
		return []Finding{{Type: TypeStudentRecord, Flag: true, Priority: 80}}
	}
	return nil
}
