package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"

	"github.com/gju-team/antispy/internal/detect"
	"github.com/gju-team/antispy/internal/payroll"
	"github.com/gju-team/antispy/internal/policy"
)

func (g *Gateway) decodeWorkspaceRequest(w http.ResponseWriter, r *http.Request, limit int64, input any) bool {
	w.Header().Set("Cache-Control", "no-store")
	kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if kind != "application/json" {
		writeErr(w, 415, "invalid_request", "Send an application/json request.")
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, g.requestLimit(limit)))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(input)
	if err == nil {
		err = decoder.Decode(new(any))
		if errors.Is(err, io.EOF) {
			return true
		}
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeErr(w, 413, "request_too_large", "Request exceeds the configured upload limit.")
	} else {
		writeErr(w, 400, "invalid_request", "Expected one JSON object with the documented fields.")
	}
	return false
}

func (g *Gateway) comparePayroll(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Current  string  `json:"current"`
		Previous *string `json:"previous"`
	}
	if !g.decodeWorkspaceRequest(w, r, 4<<20, &input) {
		return
	}
	report, err := payroll.Compare(input.Current, input.Previous)
	if err != nil {
		writeErr(w, 400, "invalid_csv", err.Error())
		return
	}
	writeJSON(w, 200, report)
}

func (g *Gateway) policyTypes() []string {
	types := []string{
		detect.TypePrivateKey, detect.TypeAPIKey, detect.TypePassword, detect.TypeNationalID,
		detect.TypeStudentRecord, detect.TypeStudentID, detect.TypePerson, detect.TypePassport, detect.TypePhone, detect.TypeEmail, detect.TypeIBAN, detect.TypeCard,
		detect.TypeSourceCode, detect.TypeConfMarker,
	}
	for _, rule := range g.cfg.CustomRules {
		types = append(types, rule.Type)
	}
	slices.Sort(types)
	return slices.Compact(types)
}

type simulatedDecision struct {
	Action  policy.Action `json:"action"`
	Reasons []string      `json:"reasons"`
}

type simulationResult struct {
	Counts   map[string]int    `json:"counts"`
	Current  simulatedDecision `json:"current"`
	Proposed simulatedDecision `json:"proposed"`
}

func (g *Gateway) simulatePolicy(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Entity   string        `json:"entity"`
		Action   policy.Action `json:"action"`
		MinCount int           `json:"min_count"`
		Prompts  []string      `json:"prompts"`
	}
	if !g.decodeWorkspaceRequest(w, r, 512<<10, &input) {
		return
	}
	switch input.Action {
	case policy.Allow, policy.Redact, policy.RouteLocal, policy.Block:
	default:
		writeErr(w, 400, "invalid_rule", "Choose one of the four policy actions.")
		return
	}
	if !slices.Contains(g.policyTypes(), input.Entity) || input.MinCount < 1 || input.MinCount > 100 ||
		len(input.Prompts) < 1 || len(input.Prompts) > 12 {
		writeErr(w, 400, "invalid_rule", "Choose a detection type, a threshold from 1 to 100, and 1 to 12 prompts.")
		return
	}
	proposed := g.pol
	proposed.Rules = make([]policy.Rule, 0, len(g.pol.Rules)+1)
	for _, rule := range g.pol.Rules {
		rule.Types = slices.DeleteFunc(slices.Clone(rule.Types), func(entity string) bool {
			return entity == input.Entity
		})
		if len(rule.Types) > 0 {
			proposed.Rules = append(proposed.Rules, rule)
		}
	}
	proposed.Rules = append(proposed.Rules, policy.Rule{
		Types: []string{input.Entity}, Action: input.Action, MinCount: input.MinCount,
	})

	results := make([]simulationResult, 0, len(input.Prompts))
	for _, prompt := range input.Prompts {
		if strings.TrimSpace(prompt) == "" || len(prompt) > 6000 {
			writeErr(w, 400, "invalid_prompt", "Each sample needs 1 to 6,000 UTF-8 bytes of text.")
			return
		}
		counts := map[string]int{}
		for _, f := range g.det.Scan(prompt) {
			counts[f.Type]++
		}
		current, candidate := g.pol.Decide(counts), proposed.Decide(counts)
		results = append(results, simulationResult{
			Counts: counts, Current: simulatedDecision(current), Proposed: simulatedDecision(candidate),
		})
	}
	writeJSON(w, 200, results)
}
