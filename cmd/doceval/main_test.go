package main

import "testing"

func TestEvalSetIsWellFormed(t *testing.T) {
	items, err := load()
	if err != nil {
		t.Fatal(err)
	}
	n := map[string]int{}
	for _, it := range items {
		n[it.Label]++
		if len(it.Text) < 40 {
			t.Errorf("too short to be a fair test: %q", it.Text)
		}
	}
	for _, l := range []string{"FINANCIAL_DOC", "LEGAL_DOC", "HR_RECORD", "SOURCE_CODE", "NONE"} {
		if n[l] < 3 {
			t.Errorf("label %s has only %d examples", l, n[l])
		}
	}
	if n["NONE"] < 12 {
		t.Error("need plenty of ordinary prompts to measure false alarms")
	}
}

func TestHeldoutIsWellFormedAndDisjoint(t *testing.T) {
	h, err := loadHeldout()
	if err != nil || len(h) < 12 {
		t.Fatalf("heldout: %v n=%d", err, len(h))
	}
	main, _ := load()
	seen := map[string]bool{}
	for _, it := range main {
		seen[it.Text] = true
	}
	hr := 0
	for _, it := range h {
		if seen[it.Text] {
			t.Errorf("held-out prompt also in the tuning set: %.50q", it.Text)
		}
		if it.Label == "HR_RECORD" {
			hr++
		}
	}
	if hr < 5 {
		t.Error("held-out set should stress HR")
	}
}

func TestAdversarialSetIsWellFormedAndDisjoint(t *testing.T) {
	adv, err := loadAdversarial()
	if err != nil || len(adv) < 12 {
		t.Fatalf("adversarial: %v n=%d", err, len(adv))
	}
	seen := map[string]bool{}
	a, _ := load()
	b, _ := loadHeldout()
	for _, it := range append(a, b...) {
		seen[it.Text] = true
	}
	none := 0
	for _, it := range adv {
		if seen[it.Text] {
			t.Errorf("overlaps another set: %.50q", it.Text)
		}
		if it.Label == "NONE" {
			none++
		}
	}
	if none < 5 {
		t.Error("need tricky ordinary prompts too")
	}
}
