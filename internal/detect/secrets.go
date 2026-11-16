package detect

import (
	"regexp"
	"strings"
)

var secretPatterns = []struct {
	re   *regexp.Regexp
	typ  string
	prio int
}{
	{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----`), TypePrivateKey, 100},
	{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----`), TypePrivateKey, 99},                  // truncated paste
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), TypeAPIKey, 90},                                      // AWS access key id
	{regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_\-]{20,}`), TypeAPIKey, 90},                                       // Anthropic
	{regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}`), TypeAPIKey, 90},                                 // OpenAI-style
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}`), TypeAPIKey, 90},                                       // GitHub tokens
	{regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,}`), TypeAPIKey, 90},                                     // GitHub fine-grained
	{regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9\-]{10,}`), TypeAPIKey, 90},                                    // Slack
	{regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}`), TypeAPIKey, 90},                                           // Google API
	{regexp.MustCompile(`\b[sr]k_live_[0-9a-zA-Z]{16,}`), TypeAPIKey, 90},                                      // Stripe
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}`), TypeAPIKey, 90}, // JWT
}

// key = value style assignments: api_key="...", password: hunter2, ...
var reAssign = regexp.MustCompile(`(?i)(?:api[ _\-]?key|apikey|secret|token|passwd|password|pwd|access[_\-]?key|auth)[\w\-]*["']?\s*[:=]\s*["']?([^\s"'<>,;]{6,})`)

// Explicit labels protect short passwords and quoted passphrases too.
var rePassword = regexp.MustCompile(`(?i)(?:^|[^\pL\pN_])(?:[a-z0-9_]+[_-])?(?:password|passwd|pwd|كلمة[ \t]+(?:المرور|السر)|كلمه[ \t]+(?:المرور|السر)|باسورد|باسوورد)(?:[ \t]*(?:[:=：])|[ \t]+(?:is|هي|هو))[ \t]*(?:\r?\n[ \t]*)?("[^"\r\n]+"|'[^'\r\n]+'|[^\s"'<>,;]+)`)
var rePasswordPlaceholder = regexp.MustCompile(`^\[PASSWORD_[1-9][0-9]*\][.!?)]*$`)
var reKeyPhrase = regexp.MustCompile(`(?i)\b(?:my|our)[ \t]+(?:api[ _-]?key|access[ _-]?token|client[ _-]?secret)[ \t]+(?:is[ \t]+)?["']?([^\s"'<>,;]{8,})`)
var reAPIKeyPlaceholder = regexp.MustCompile(`^\[API_KEY_[1-9][0-9]*\][.!?)]*$`)

// long opaque tokens with no keyword in front of them
var reOpaque = regexp.MustCompile(`\b[A-Za-z0-9_\-]{32,}\b`)

var placeholderHints = []string{"your_", "your-", "xxxx", "changeme", "example", "placeholder", "environ", "getenv", "process.env", "${", "$(", "{{", "config."}

func scanSecrets(text string) []Finding {
	var out []Finding
	for _, p := range secretPatterns {
		out = append(out, findAll(text, p.re, p.typ, p.prio, nil)...)
	}

	for _, m := range rePassword.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[2], m[3]
		if text[start] == '"' || text[start] == '\'' {
			start++
			end--
		}
		value := text[start:end]
		if rePasswordPlaceholder.MatchString(value) || looksLikeCode(strings.ToLower(value)) {
			continue
		}
		out = append(out, Finding{Type: TypePassword, Start: start, End: end, Value: value, Priority: 80})
	}
	for _, m := range append(reAssign.FindAllStringSubmatchIndex(text, -1), reKeyPhrase.FindAllStringSubmatchIndex(text, -1)...) {
		keyPart := strings.ToLower(text[m[0]:m[2]])
		vs, ve := m[2], m[3]
		val := text[vs:ve]
		lower := strings.ToLower(val)

		if strings.Contains(keyPart, "pass") || strings.Contains(keyPart, "pwd") {
			continue
		}

		if len(val) < 8 || reAPIKeyPlaceholder.MatchString(val) || looksLikeCode(lower) || shannon(val) < 3.0 {
			continue
		}
		if !(hasDigit(val) && hasLetter(val)) && len(val) < 20 {
			continue
		}
		out = append(out, Finding{Type: TypeAPIKey, Start: vs, End: ve, Value: val, Priority: 70})
	}

	for _, m := range reOpaque.FindAllStringIndex(text, -1) {
		s, e := m[0], m[1]
		val := text[s:e]
		if isHex(val) || !hasDigit(val) || !hasLetter(val) || shannon(val) < 4.3 {
			continue
		}
		out = append(out, Finding{Type: TypeAPIKey, Start: s, End: e, Value: val, Priority: 30})
	}
	return out
}

func looksLikeCode(lower string) bool {
	for _, h := range placeholderHints {
		if strings.Contains(lower, h) {
			return true
		}
	}
	return strings.HasSuffix(lower, "[") || strings.HasSuffix(lower, "(") || strings.HasPrefix(lower, "$")
}
