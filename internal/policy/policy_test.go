package policy

import "testing"

func TestDecide(t *testing.T) {
	p := Default()
	cases := []struct {
		name   string
		counts map[string]int
		want   Action
	}{
		{"nothing", map[string]int{}, Allow},
		{"password redacts", map[string]int{"PASSWORD": 1}, Redact},
		{"phone only", map[string]int{"PHONE": 1}, Redact},
		{"id and email", map[string]int{"JO_NATIONAL_ID": 1, "EMAIL": 1}, Redact},
		{"api key", map[string]int{"API_KEY": 1}, Block},
		{"key beats phone", map[string]int{"API_KEY": 1, "PHONE": 2}, Block},
		{"private key blocks", map[string]int{"PRIVATE_KEY": 1, "API_KEY": 1}, Block},
		{"many entities go local", map[string]int{"PHONE": 3, "EMAIL": 2}, RouteLocal},
		{"unknown type uses default", map[string]int{"SOMETHING_NEW": 1}, Redact},
	}
	for _, c := range cases {
		if got := p.Decide(c.counts).Action; got != c.want {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
		}
	}
}

func TestMinCount(t *testing.T) {
	p := Policy{Default: Allow, Rules: []Rule{{Types: []string{"EMAIL"}, Action: Block, MinCount: 3}}}
	if got := p.Decide(map[string]int{"EMAIL": 2}).Action; got != Allow {
		t.Errorf("2 emails: got %s", got)
	}
	if got := p.Decide(map[string]int{"EMAIL": 3}).Action; got != Block {
		t.Errorf("3 emails: got %s", got)
	}
}

func TestValidate(t *testing.T) {
	if err := Default().Validate(); err != nil {
		t.Fatal(err)
	}
	bad := Policy{Default: "REDCAT"}
	if bad.Validate() == nil {
		t.Fatal("typo in action must be rejected, otherwise it silently behaves like ALLOW")
	}
}

func TestValidateAllowsOmittedDefault(t *testing.T) {
	p := Policy{Rules: []Rule{{Types: []string{"EMAIL"}, Action: Block}}}
	if err := p.Validate(); err != nil {
		t.Fatalf("a policy without a default must load: %v", err)
	}
	if got := p.Decide(map[string]int{"PHONE": 1}).Action; got != Redact {
		t.Fatalf("omitted default must behave as REDACT, got %s", got)
	}
}

func TestFlagTypesNeverRedacted(t *testing.T) {
	p := Policy{
		Rules:     []Rule{{Types: []string{"SOURCE_CODE"}, Action: Redact}},
		FlagTypes: map[string]bool{"SOURCE_CODE": true, "CUSTOM_DOC": true},
	}
	if d := p.Decide(map[string]int{"SOURCE_CODE": 1}); d.Action != RouteLocal {
		t.Errorf("explicit REDACT on a flag must become ROUTE_LOCAL, got %s", d.Action)
	}
	if d := p.Decide(map[string]int{"CUSTOM_DOC": 1}); d.Action != RouteLocal {
		t.Errorf("uncovered flag must default to ROUTE_LOCAL, got %s", d.Action)
	}
	p.Rules = []Rule{{Types: []string{"SOURCE_CODE"}, Action: Allow}}
	if d := p.Decide(map[string]int{"SOURCE_CODE": 1}); d.Action != Allow {
		t.Errorf("explicit ALLOW is honoured, got %s", d.Action)
	}
}

func TestDefaultPolicyKeepsDocumentsLocal(t *testing.T) {
	for _, typ := range []string{"SOURCE_CODE", "FINANCIAL_DOC", "LEGAL_DOC", "HR_RECORD", "CONFIDENTIAL_MARKER"} {
		if d := Default().Decide(map[string]int{typ: 1}); d.Action != RouteLocal {
			t.Errorf("%s -> %s", typ, d.Action)
		}
	}
}
