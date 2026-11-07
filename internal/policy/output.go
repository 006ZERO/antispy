package policy

import "fmt"

// Output is the policy for the model's REPLY. Unlike the inbound policy it is
// decided per finding: each detected span gets its own action.
//
//	ALLOW  - leave it alone (the default for most types, replies often contain emails etc.)
//	REDACT - replace the span with [REDACTED_<TYPE>]
//	BLOCK  - withhold the whole reply (finish_reason "content_filter")
type Output struct {
	Enabled bool   `json:"enabled"`
	Default Action `json:"default"`
	Rules   []Rule `json:"rules"`
}

func DefaultOutput() Output {
	return Output{
		Enabled: true,
		Default: Allow,
		Rules: []Rule{
			{Types: []string{"PRIVATE_KEY"}, Action: Block},
			{Types: []string{"API_KEY", "PASSWORD", "CREDIT_CARD", "IBAN"}, Action: Redact},
		},
	}
}

// ActionFor returns the action for one entity type found in a reply.
func (o Output) ActionFor(typ string) Action {
	for _, r := range o.Rules {
		for _, t := range r.Types {
			if t == typ {
				return r.Action
			}
		}
	}
	if o.Default == "" {
		return Allow
	}
	return o.Default
}

func (o Output) Validate() error {
	ok := func(a Action) bool { return a == Allow || a == Redact || a == Block }
	if o.Default != "" && !ok(o.Default) {
		return fmt.Errorf("output default %q must be ALLOW, REDACT or BLOCK", o.Default)
	}
	for _, r := range o.Rules {
		if !ok(r.Action) {
			return fmt.Errorf("output rule %v: action %q must be ALLOW, REDACT or BLOCK", r.Types, r.Action)
		}
	}
	return nil
}
