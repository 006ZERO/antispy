package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func postWorkspace(t *testing.T, handler http.Handler, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", path, strings.NewReader(string(data)))
	req.Header.Set("Content-Type", "application/json")
	result := httptest.NewRecorder()
	handler.ServeHTTP(result, req)
	return result
}

func TestPayrollAndPolicySimulationNeverCallModelsOrChangePolicy(t *testing.T) {
	handler, cloud, local := setup(t)
	report := postWorkspace(t, handler, "/api/payroll/compare", map[string]string{
		"current": "employee_id,department,salary,employee_name\nsensitive-id,Engineering,10.125,Example Person\n",
	})
	if report.Code != 200 || !strings.Contains(report.Body.String(), `"total":10125`) ||
		strings.Contains(report.Body.String(), "Example Person") || strings.Contains(report.Body.String(), "sensitive-id") {
		t.Fatalf("unexpected payroll response status %d", report.Code)
	}

	prompt := "Please call 0791234567."
	simulated := postWorkspace(t, handler, "/api/policy/simulate", map[string]any{
		"entity": "PHONE", "action": "BLOCK", "min_count": 1, "prompts": []string{prompt, "Write a checklist."},
	})
	var results []simulationResult
	if err := json.Unmarshal(simulated.Body.Bytes(), &results); err != nil ||
		simulated.Code != 200 || len(results) != 2 || results[0].Current.Action != "REDACT" ||
		results[0].Proposed.Action != "BLOCK" || results[1].Proposed.Action != "ALLOW" ||
		strings.Contains(simulated.Body.String(), "0791234567") {
		t.Fatalf("unexpected simulation: HTTP %d, %+v, %v", simulated.Code, results, err)
	}
	events := httptest.NewRecorder()
	handler.ServeHTTP(events, httptest.NewRequest("GET", "/api/events", nil))
	if events.Body.String() != "[]\n" {
		t.Fatal("workspace tools must leave the request audit untouched")
	}
	if _, n := cloud.seen(); n != 0 {
		t.Fatal("workspace called the cloud")
	}
	if _, n := local.seen(); n != 0 {
		t.Fatal("workspace called the local model")
	}

	actual := post(handler, prompt, false)
	if actual.Header().Get("X-Antispy-Action") != "REDACT" {
		t.Fatalf("policy simulation changed the live policy: %+v", actual.Header())
	}
}
