package payroll

import (
	"strings"
	"testing"
)

func TestCompareUsesExactAmountsAndSourceLines(t *testing.T) {
	previous := "\uFEFFemployee_id,department,salary\na,Engineering,100.125\nb,Engineering,20\nc,Engineering,0.100\nd,Support,40\n"
	current := "department,salary,employee_id,employee_name\nEngineering,101.125,a,First\n\nEngineering,21,b,Second\nEngineering,0.100,c,Third\nSales,10,x,Fourth\n"
	report, err := Compare(current, &previous)
	if err != nil {
		t.Fatal(err)
	}
	if !report.HasPrevious || report.Current.Total != 132225 || report.Previous.Total != 160225 || report.Change != -28000 {
		t.Fatalf("unexpected totals: %+v", report)
	}
	engineering := report.Departments[0]
	if len(report.Departments) != 3 || engineering.Name != "Engineering" || engineering.Change != 2000 || !engineering.Shareable {
		t.Fatalf("unexpected department report: %+v", report.Departments)
	}
	if len(engineering.Current.Rows) != 3 || engineering.Current.Rows[1] != (Row{Line: 4, Amount: 21000}) {
		t.Fatalf("unexpected current evidence: %+v", engineering.Current.Rows)
	}
	if report.Departments[1].Shareable || report.Departments[2].Shareable {
		t.Fatal("small or unmatched departments must stay out of the sharing draft")
	}
}

func TestCompareRejectsInvalidPayroll(t *testing.T) {
	header := "employee_id,department,salary\n"
	for _, tc := range []struct{ input, want string }{
		{"employee_id,salary\na,20", "expected employee_id, department and salary"},
		{header + "secret-employee-id,Support,10\nsecret-employee-id,Support,20", "line 3 needs a unique employee_id"},
		{header + "a,Support,12.0001", "line 2 has an invalid salary"},
		{header + "a,Support,-1", "line 2 has an invalid salary"},
		{header + "a,Support,1000000000.001", "line 2 has an invalid salary"},
		{header + "a,Support", "invalid CSV record starting on line 2"},
	} {
		_, err := Compare(tc.input, nil)
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "secret-employee-id") {
			t.Errorf("expected a safe error containing %q, got %v", tc.want, err)
		}
	}
}

func TestAnalyzeOneFile(t *testing.T) {
	report, err := Compare("employee_id,department,salary\na,Support,0.001\nb,Support,0.01\nc,Support,0.1", nil)
	if err != nil || report.HasPrevious || report.Current.Total != 111 ||
		len(report.Departments) != 1 || !report.Departments[0].Shareable {
		t.Fatalf("unexpected report %+v, err=%v", report, err)
	}
}
