// Package policy turns "what was found" into "what to do about it".
package policy

import (
	"fmt"
	"sort"
	"strings"
)

type Action string

const (
	Allow      Action = "ALLOW"       // send as-is to the cloud
	Redact     Action = "REDACT"      // replace values with placeholders, send to cloud, restore reply
	RouteLocal Action = "ROUTE_LOCAL" // send the ORIGINAL text to the local model; nothing leaves the network
	Block      Action = "BLOCK"       // refuse the request
)

var rank = map[Action]int{Allow: 0, Redact: 1, RouteLocal: 2, Block: 3}

// Rule maps entity types to an action. It fires when the combined count of
// its types is at least MinCount (default 1).
type Rule struct {
	Types    []string `json:"types"`
	Action   Action   `json:"action"`
	MinCount int      `json:"min_count,omitempty"`
}

type Policy struct {
	// Default applies to detected entity types that no rule covers.
	Default Action `json:"default"`
	Rules   []Rule `json:"rules"`
	// RouteLocalAtTotal sends the whole prompt to the local model when this many
	// entities (of any type) are found. 0 disables it.
	RouteLocalAtTotal int `json:"route_local_at_total,omitempty"`

	// FlagTypes are document-level types ("this prompt is source code"). The
	// gateway fills it from the detector. They have no span to redact, so
	// REDACT would protect nothing: such a rule is treated as ROUTE_LOCAL, and
	// a flag type no rule covers defaults to ROUTE_LOCAL. Only an explicit
	// ALLOW, ROUTE_LOCAL or BLOCK rule is honoured as written.
	FlagTypes map[string]bool `json:"-"`
}

type Decision struct {
	Action  Action
	Reasons []string
}

// Default is the policy shipped with Anti-Spy.
func Default() Policy {
	return Policy{
		Default: Redact,
		Rules: []Rule{
			// The category itself does not prohibit sharing; redact its identity fields.
			{Types: []string{"STUDENT_RECORD"}, Action: Allow},
			{Types: []string{"PRIVATE_KEY", "API_KEY"}, Action: Block},
			{Types: []string{"IBAN", "CREDIT_CARD"}, Action: RouteLocal},
			{Types: []string{"SOURCE_CODE", "FINANCIAL_DOC", "LEGAL_DOC", "HR_RECORD", "CONFIDENTIAL_MARKER"}, Action: RouteLocal},
			{Types: []string{"PASSWORD", "JO_NATIONAL_ID", "STUDENT_ID", "PERSON_NAME", "PASSPORT", "PHONE", "EMAIL"}, Action: Redact},
		},
		RouteLocalAtTotal: 5,
	}
}

func (p Policy) Validate() error {
	check := func(a Action) error {
		if _, ok := rank[a]; !ok {
			return fmt.Errorf("unknown action %q (use ALLOW, REDACT, ROUTE_LOCAL or BLOCK)", a)
		}
		return nil
	}
	if p.Default != "" { // empty means "REDACT", see Decide
		if err := check(p.Default); err != nil {
			return err
		}
	}
	for _, r := range p.Rules {
		if err := check(r.Action); err != nil {
			return err
		}
	}
	return nil
}

// Decide returns the strictest action demanded by any finding.
func (p Policy) Decide(counts map[string]int) Decision {
	best := Allow
	var reasons []string
	bump := func(a Action, why string) {
		if rank[a] > rank[best] {
			best = a
		}
		reasons = append(reasons, why)
	}

	covered := map[string]bool{}
	for _, r := range p.Rules {
		n, flagRule := 0, false
		for _, t := range r.Types {
			n += counts[t]
			if counts[t] > 0 && p.FlagTypes[t] {
				flagRule = true
			}
		}
		min := r.MinCount
		if min < 1 {
			min = 1
		}
		if n < min {
			continue
		}
		act, note := r.Action, ""
		if act == Redact && flagRule {
			act, note = RouteLocal, " (document-level: cannot be redacted)"
		}
		for _, t := range r.Types {
			covered[t] = true
		}
		bump(act, fmt.Sprintf("%s x%d -> %s%s", strings.Join(r.Types, "+"), n, act, note))
	}

	types := make([]string, 0, len(counts))
	total := 0
	for t, n := range counts {
		total += n
		types = append(types, t)
	}
	sort.Strings(types)
	for _, t := range types {
		if counts[t] == 0 || covered[t] {
			continue
		}
		def := p.Default
		if def == "" {
			def = Redact
		}
		if p.FlagTypes[t] {
			def = RouteLocal
		}
		bump(def, fmt.Sprintf("%s x%d -> %s (default)", t, counts[t], def))
	}
	if p.RouteLocalAtTotal > 0 && total >= p.RouteLocalAtTotal {
		bump(RouteLocal, fmt.Sprintf("%d entities in one prompt -> %s", total, RouteLocal))
	}
	return Decision{Action: best, Reasons: reasons}
}
