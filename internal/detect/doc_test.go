package detect

import "testing"

func hasType(fs []Finding, typ string) bool {
	for _, f := range fs {
		if f.Type == typ {
			return true
		}
	}
	return false
}

const goCode = `package main

import "fmt"

func total(items []Item) float64 {
	sum := 0.0
	for _, it := range items {
		sum += it.Price * float64(it.Qty)
	}
	return sum
}
`

func TestCodeDetected(t *testing.T) {
	e := New()
	cases := map[string]string{
		"go":     goCode,
		"fenced": "why does this fail?\n```\nx = 1\ny = 2\nz = x + y\n```\n",
		"sql":    "SELECT id, name\nFROM customers\nWHERE balance > 1000\nGROUP BY name\nORDER BY id\n",
		"js":     "const a = require('a');\nconst b = a.run(1);\nif (b) {\n  console.log(b);\n}\n",
	}
	for name, txt := range cases {
		if !hasType(e.Scan(txt), TypeSourceCode) {
			t.Errorf("%s: code not detected", name)
		}
	}
}

func TestProseIsNotCode(t *testing.T) {
	e := New()
	for _, txt := range []string{
		"Can you explain what a for loop is in Go? I use `for i := 0; i < n; i++` sometimes.",
		"Please summarise the meeting notes.\nWe discussed hiring.\nBudget was tight.\nNext steps are open.\nThanks.",
		"Write a polite email to my landlord about the broken heater. Keep it short.",
		"",
	} {
		if hasType(e.Scan(txt), TypeSourceCode) {
			t.Errorf("false positive on %q", txt)
		}
	}
}

func TestBuiltinMarkers(t *testing.T) {
	e := New()
	for _, txt := range []string{
		"INTERNAL USE ONLY\nQ3 plan: we will cut vendors.",
		"This memo is strictly confidential, please rewrite it.",
		"وثيقة سري للغاية حول خطة العام القادم",
	} {
		fs := e.Scan(txt)
		if !hasType(fs, TypeConfMarker) {
			t.Errorf("marker missed in %q", txt)
		}
		for _, f := range fs {
			if f.Type == TypeConfMarker && !f.Flag {
				t.Error("marker must be document-level")
			}
		}
	}
	if hasType(e.Scan("How do I keep my diary confidential?"), TypeConfMarker) {
		t.Error("the word confidential alone must not fire")
	}
}

func TestCustomRules(t *testing.T) {
	e, err := NewWithOptions(Options{Custom: []CustomRule{
		{Type: "PROJECT_NAME", Terms: []string{"Falcon-X", "Project Atlas"}},
		{Type: "INTERNAL_URL", Patterns: []string{`https?://[a-z0-9.-]+\.corp\.example\.com\S*`}},
		{Type: "ACME_RESTRICTED", Flag: true, Terms: []string{"Acme Restricted"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	txt := "Status of falcon-x at https://wiki.corp.example.com/falcon and project atlas. Acme Restricted."
	fs := e.Scan(txt)
	n := map[string]int{}
	for _, f := range fs {
		n[f.Type]++
		if !f.Flag && txt[f.Start:f.End] != f.Value {
			t.Errorf("span/value mismatch for %s", f.Type)
		}
	}
	if n["PROJECT_NAME"] != 2 || n["INTERNAL_URL"] != 1 || n["ACME_RESTRICTED"] != 1 {
		t.Errorf("counts = %v", n)
	}
	if !e.IsFlag("ACME_RESTRICTED") || e.IsFlag("PROJECT_NAME") {
		t.Error("IsFlag wrong")
	}
	if hasType(e.Scan("The falconx bird"), "PROJECT_NAME") || hasType(e.Scan("superfalcon-xy"), "PROJECT_NAME") {
		t.Error("terms must match whole words")
	}
}

func TestCustomRuleValidation(t *testing.T) {
	bad := []CustomRule{
		{Type: "lower", Terms: []string{"abc"}},
		{Type: "OK_TYPE"},
		{Type: "OK_TYPE", Terms: []string{"a"}},
		{Type: "OK_TYPE", Patterns: []string{"("}},
		{Type: "OK_TYPE", Patterns: []string{"a*"}},
	}
	for i, r := range bad {
		if _, err := NewWithOptions(Options{Custom: []CustomRule{r}}); err == nil {
			t.Errorf("case %d should be rejected", i)
		}
	}
}

func TestFlagsComeFirstAndSurviveMerge(t *testing.T) {
	e := New()
	fs := e.Scan("INTERNAL USE ONLY\ncall 0791234567")
	if len(fs) < 2 || !fs[0].Flag {
		t.Fatalf("flag should lead: %+v", fs)
	}
	m := Merge(fs, []Finding{{Type: TypeSourceCode, Flag: true}})
	if !hasType(m, TypeSourceCode) || !hasType(m, TypePhone) {
		t.Errorf("merge lost something: %+v", m)
	}
}

func TestQuestionsAboutConfidentialityTopicsAreNotMarkers(t *testing.T) {
	e := New()
	for _, txt := range []string{
		"What are the usual clauses in a non-disclosure agreement?",
		"Explain what a trade secret is and how companies protect one.",
		"How do I keep my diary confidential?",
	} {
		if hasType(e.Scan(txt), TypeConfMarker) {
			t.Errorf("topic question flagged as a marker: %q", txt)
		}
	}
}
