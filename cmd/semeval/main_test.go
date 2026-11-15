package main

import "testing"

func TestScoring(t *testing.T) {
	got := map[string]bool{"Dr. Yousef Mansour": true, "Apple": true}
	if !coveredBy(got, "Yousef Mansour") {
		t.Error("a name inside a longer span is still covered")
	}
	if coveredBy(got, "Dina Jaber") {
		t.Error("an absent name must not be covered")
	}
	want := map[string]bool{"Yousef Mansour": true}
	if !relatesTo("Dr. Yousef Mansour", want) {
		t.Error("padded span is not a false alarm")
	}
	if relatesTo("Apple", want) {
		t.Error("unrelated span is a false alarm")
	}
}
