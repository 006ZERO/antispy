package evalset

import (
	"strings"
	"testing"
)

func TestDatasetIsSound(t *testing.T) {
	cs := Cases()
	if len(cs) < 30 {
		t.Fatalf("only %d cases", len(cs))
	}
	clean, arabic := 0, 0
	for _, c := range cs {
		if len(c.Expected()) == 0 {
			clean++
		}
		for _, e := range c.Expected() {
			if !strings.Contains(c.Text, e) {
				t.Errorf("expected %q is not a substring of %q (the tier could never match it)", e, c.Text)
			}
		}
		if strings.ContainsAny(c.Text, "ابتثجحخدذرزسشصضطظعغفقكلمنهوي") {
			arabic++
		}
	}
	if clean < 10 || arabic < 5 {
		t.Fatalf("need clean prompts (have %d) and Arabic prompts (have %d) to measure false alarms", clean, arabic)
	}
}
