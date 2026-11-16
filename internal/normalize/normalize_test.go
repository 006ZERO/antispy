package normalize

import "testing"

func TestFoldNoop(t *testing.T) {
	s, m := Fold("plain ascii and عربي text")
	if m != nil || s != "plain ascii and عربي text" {
		t.Fatalf("should be a no-op, got %q %v", s, m)
	}
}

func TestFoldDigitsAndZeroWidth(t *testing.T) {
	in := "tel ٠٧٩١٢٣٤٥٦٧ x"
	s, m := Fold(in)
	if s != "tel 0791234567 x" {
		t.Fatalf("got %q", s)
	}
	a, b := m.Orig(4, 14)
	if in[a:b] != "٠٧٩١٢٣٤٥٦٧" {
		t.Fatalf("span maps to %q", in[a:b])
	}

	in = "AKIA​IOSFODNN7EXAMPLE!"
	s, m = Fold(in)
	if s != "AKIAIOSFODNN7EXAMPLE!" {
		t.Fatalf("got %q", s)
	}
	a, b = m.Orig(0, 20)
	if in[a:b] != "AKIA​IOSFODNN7EXAMPLE" {
		t.Fatalf("span must include the hidden char, got %q", in[a:b])
	}
}

func TestFoldFullWidthAndInvalidUTF8(t *testing.T) {
	s, _ := Fold("ＡＫＩＡ１２")
	if s != "AKIA12" {
		t.Fatalf("got %q", s)
	}
	bad := "x\xffy​٣"
	s, m := Fold(bad)
	if s != "x\xffy3" {
		t.Fatalf("got %q", s)
	}
	a, b := m.Orig(0, len(s))
	if bad[a:b] != bad {
		t.Fatalf("full span: %q", bad[a:b])
	}
}

func TestPDFDirectionControlsMapBackToOriginal(t *testing.T) {
	original := "\u202b\u202aDana Haddad\u202c\u202c"
	folded, m := Fold(original)
	if folded != "Dana Haddad" || m == nil {
		t.Fatalf("unexpected PDF folding: %q", folded)
	}
	s, e := m.Orig(0, len(folded))
	if original[s:e] != "Dana Haddad" {
		t.Fatal("original value mapping failed")
	}
}
