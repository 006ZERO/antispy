package detect

import (
	"sort"
	"strings"
	"testing"
)

func types(fs []Finding) []string {
	var t []string
	for _, f := range fs {
		t = append(t, f.Type)
	}
	sort.Strings(t)
	return t
}

func TestDetects(t *testing.T) {
	e := New()
	cases := []struct {
		name string
		in   string
		want []string
	}{
		{"aws key", "export KEY=AKIAIOSFODNN7EXAMPLE now", []string{TypeAPIKey}},
		{"openai key", "use sk-proj-abcdEFGH1234abcdEFGH1234abcd please", []string{TypeAPIKey}},
		{"github token", "token ghp_abcdefghijklmnopqrstuvwxyz0123456789", []string{TypeAPIKey}},
		{"jwt", "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r", []string{TypeAPIKey}},
		{"private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIEabc123\n-----END RSA PRIVATE KEY-----", []string{TypePrivateKey}},
		{"private key header only", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk", []string{TypePrivateKey}},
		{"password assign", `db_password = "hunter2hunter"`, []string{TypePassword}},
		{"api key assign", `api_key: "q8Zx3LmP0vTn5RwB"`, []string{TypeAPIKey}},
		{"jo id with context", "الرقم الوطني 2001234567 للموظف", []string{TypeNationalID}},
		{"jo id english context", "National ID number: 1987654321", []string{TypeNationalID}},
		{"jo id 9-prefix", "employee 9861012345 joined", []string{TypeNationalID}},
		{"passport", "Passport No: K1234567 expires 2030", []string{TypePassport}},
		{"jo phone local", "call 0791234567 today", []string{TypePhone}},
		{"jo phone intl", "call +962 79 123 4567 today", []string{TypePhone}},
		{"jo phone 00", "call 00962791234567 today", []string{TypePhone}},
		{"email", "mail ahmad.k@example.jo please", []string{TypeEmail}},
		{"iban", "pay to JO94CBJO0010000000000131000302 now", []string{TypeIBAN}},
		{"card", "card 4111 1111 1111 1111 exp 12/29", []string{TypeCard}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := types(e.Scan(c.in))
			if strings.Join(got, ",") != strings.Join(c.want, ",") {
				t.Fatalf("Scan(%q) types = %v, want %v", c.in, got, c.want)
			}
		})
	}
}

func TestNoFalsePositives(t *testing.T) {
	e := New()
	clean := []string{
		"Please summarise this article about distributed systems.",
		"git commit 3f786850e387550fdab836ed7e6dc881de23001b fixed it",
		`token := os.Getenv("API_TOKEN")`,
		`password = os.environ["DB_PASSWORD"]`,
		`api_key = "YOUR_API_KEY_HERE"`,
		"The meeting is at 10:30 on 2026-11-16 in Hall F.",
		"Order 12345 shipped, total 1999 JOD.",
		"timestamp 1700000000 is a unix time",
		"version 1.24.7 released",
		"call me at 12345",
		"a 7 digit number 1234567 without context",
	}
	for _, in := range clean {
		if fs := e.Scan(in); len(fs) != 0 {
			t.Errorf("Scan(%q) = %v, want no findings", in, types(fs))
		}
	}
}

func TestOffsetsAndValue(t *testing.T) {
	e := New()
	in := "key AKIAIOSFODNN7EXAMPLE end"
	fs := e.Scan(in)
	if len(fs) != 1 {
		t.Fatalf("want 1 finding, got %d", len(fs))
	}
	if in[fs[0].Start:fs[0].End] != "AKIAIOSFODNN7EXAMPLE" || fs[0].Value != "AKIAIOSFODNN7EXAMPLE" {
		t.Fatalf("bad span: %+v", fs[0])
	}
}

func TestOverlapPrefersSecret(t *testing.T) {
	// the AWS key is also matched by the assignment rule; only one finding must remain
	fs := New().Scan(`aws_access_key = "AKIAIOSFODNN7EXAMPLE"`)
	if len(fs) != 1 || fs[0].Type != TypeAPIKey {
		t.Fatalf("want a single API_KEY, got %v", types(fs))
	}
}

func TestMultipleEntities(t *testing.T) {
	in := "Name Ali, National ID 9861012345, phone 0791234567, mail a@b.jo, key AKIAIOSFODNN7EXAMPLE"
	got := types(New().Scan(in))
	want := []string{TypeAPIKey, TypeEmail, TypeNationalID, TypePhone}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestChecksums(t *testing.T) {
	if !ibanValid("JO94 CBJO 0010 0000 0000 0131 0003 02") {
		t.Error("valid IBAN rejected")
	}
	if ibanValid("JO95CBJO0010000000000131000302") {
		t.Error("invalid IBAN accepted")
	}
	if !luhn("4111111111111111") || luhn("4111111111111112") {
		t.Error("luhn wrong")
	}
}

func TestEvasionIsFolded(t *testing.T) {
	e := New()
	cases := []struct{ name, in, want, typ string }{
		{"arabic-indic phone", "call ٠٧٩١٢٣٤٥٦٧ now", "٠٧٩١٢٣٤٥٦٧", TypePhone},
		{"persian digits phone", "call ۰۷۹۱۲۳۴۵۶۷ now", "۰۷۹۱۲۳۴۵۶۷", TypePhone},
		{"arabic id", "الرقم الوطني ٩٨٦١٠١٢٣٤٥ للموظف", "٩٨٦١٠١٢٣٤٥", TypeNationalID},
		{"zero-width in key", "key AKIA​IOSFODNN7EXAMPLE end", "AKIA​IOSFODNN7EXAMPLE", TypeAPIKey},
		{"fullwidth key", "key ＡＫＩＡIOSFODNN7EXAMPLE end", "ＡＫＩＡIOSFODNN7EXAMPLE", TypeAPIKey},
	}
	for _, c := range cases {
		fs := e.Scan(c.in)
		if len(fs) != 1 || fs[0].Type != c.typ {
			t.Errorf("%s: got %v", c.name, types(fs))
			continue
		}
		if c.in[fs[0].Start:fs[0].End] != c.want || fs[0].Value != c.want {
			t.Errorf("%s: span %q value %q, want %q", c.name, c.in[fs[0].Start:fs[0].End], fs[0].Value, c.want)
		}
	}
}
