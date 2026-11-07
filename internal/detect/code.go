package detect

import (
	"regexp"
	"strings"
)

// The code detector answers one question: "is this prompt a chunk of source
// code, not prose?". It is a heuristic and says so: it needs several
// consecutive code-looking lines (default 5), so a one-line example in a
// question is not flagged, while a pasted function, query or config file is.

var (
	reFence = regexp.MustCompile("(?s)```[^\\n]*\\n(.*?)(?:```|$)")

	// language keywords at the start of a line
	reCodeStart = regexp.MustCompile(`^(?:func|def|class|import|from|package|public|private|protected|static|const|let|var|return|if|for|while|else|elif|try|catch|except|finally|fn|struct|interface|enum|impl|use|using|namespace|switch|case|throw|raise|yield|lambda|async|await|export|SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|WITH|#include|#define|resource|module|variable)\b`)
	// upper-case SQL clauses are code even without punctuation
	reSQLClause  = regexp.MustCompile(`^(?:SELECT|FROM|WHERE|GROUP BY|ORDER BY|HAVING|JOIN|LEFT JOIN|INNER JOIN|INSERT INTO|VALUES|DELETE FROM|CREATE TABLE|ALTER TABLE|CREATE INDEX)\b`)
	reCodeSym    = regexp.MustCompile(`[(){};=<>\[\]]`)
	reCodeOps    = regexp.MustCompile(`(=>|->|::|:=|==|!=|<=|>=|&&|\|\||\+\+|\+=|-=)`)
	reCodeAssign = regexp.MustCompile(`^[A-Za-z_][\w.\[\]]*\s*[:+\-*/]?=\s*[^=\s]`)
)

func codeDetector(minLines int) detector {
	return func(text string) []Finding {
		if hasCode(text, minLines) {
			return []Finding{{Type: TypeSourceCode, Flag: true, Priority: 40}}
		}
		return nil
	}
}

func hasCode(text string, minLines int) bool {
	// fenced blocks are an explicit "this is code" signal
	for _, m := range reFence.FindAllStringSubmatch(text, -1) {
		n := 0
		for _, ln := range strings.Split(m[1], "\n") {
			if strings.TrimSpace(ln) != "" {
				n++
			}
		}
		if n >= 3 {
			return true
		}
	}

	lines := strings.Split(text, "\n")
	if len(lines) > 20000 {
		lines = lines[:20000]
	}
	run, blanks, prev := 0, 0, false
	for _, ln := range lines {
		if strings.TrimSpace(ln) == "" {
			if run > 0 {
				blanks++
				if blanks >= 2 { // two blank lines end a block
					run, blanks, prev = 0, 0, false
				}
			}
			continue
		}
		if codeLike(ln, prev) {
			run++
			blanks, prev = 0, true
			if run >= minLines {
				return true
			}
		} else {
			run, blanks, prev = 0, 0, false
		}
	}
	return false
}

// codeLike judges one line. prevCode lets indented continuation lines of a
// block count even when they look like plain statements.
func codeLike(line string, prevCode bool) bool {
	t := strings.TrimSpace(line)
	switch {
	case strings.HasSuffix(t, "{"), strings.HasSuffix(t, "}"), strings.HasSuffix(t, ";"):
		return true
	case strings.HasPrefix(t, "//"), strings.HasPrefix(t, "/*"), strings.HasPrefix(t, "*/"):
		return true
	case reSQLClause.MatchString(t):
		return true
	case reCodeStart.MatchString(t) && reCodeSym.MatchString(t):
		return true
	case reCodeOps.MatchString(t) && reCodeSym.MatchString(t):
		return true
	case reCodeAssign.MatchString(t) && strings.ContainsAny(t, "([\"'0123456789"):
		return true
	case prevCode && (strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "\t")):
		return true
	}
	return false
}
