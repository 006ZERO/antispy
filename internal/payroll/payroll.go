// Package payroll compares payroll CSVs using exact thousandths of a currency unit.
package payroll

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const MaxFileBytes = 256 << 10
const maxRows = 2000
const minShareRows = 3

type Row struct {
	Line   int   `json:"line"`
	Amount int64 `json:"amount"`
}

type Period struct {
	Total int64 `json:"total"`
	Count int   `json:"count"`
	Rows  []Row `json:"rows,omitempty"`
}

type Department struct {
	Name      string `json:"name"`
	Current   Period `json:"current"`
	Previous  Period `json:"previous"`
	Change    int64  `json:"change"`
	Shareable bool   `json:"shareable"`
}

type Report struct {
	HasPrevious bool         `json:"has_previous"`
	Current     Period       `json:"current"`
	Previous    Period       `json:"previous"`
	Change      int64        `json:"change"`
	Departments []Department `json:"departments"`
}

type dataset struct {
	total       Period
	departments map[string]Period
}

// Compare analyzes the current file and, optionally, a previous period.
// The returned report contains CSV line numbers and amounts but no employee IDs.
func Compare(current string, previous *string) (Report, error) {
	now, err := parse(current)
	if err != nil {
		return Report{}, fmt.Errorf("Current CSV: %w", err)
	}
	var before dataset
	if previous != nil {
		before, err = parse(*previous)
		if err != nil {
			return Report{}, fmt.Errorf("Previous CSV: %w", err)
		}
	}

	names := make(map[string]bool, len(now.departments)+len(before.departments))
	for name := range now.departments {
		names[name] = true
	}
	for name := range before.departments {
		names[name] = true
	}
	report := Report{
		HasPrevious: previous != nil, Current: now.total, Previous: before.total,
		Change: now.total.Total - before.total.Total,
	}
	for name := range names {
		current, previous := now.departments[name], before.departments[name]
		report.Departments = append(report.Departments, Department{
			Name: name, Current: current, Previous: previous, Change: current.Total - previous.Total,
			Shareable: current.Count >= minShareRows && (!report.HasPrevious || previous.Count >= minShareRows),
		})
	}
	sort.Slice(report.Departments, func(i, j int) bool {
		return report.Departments[i].Name < report.Departments[j].Name
	})
	return report, nil
}

func parse(text string) (dataset, error) {
	data := dataset{departments: map[string]Period{}}
	if len(text) > MaxFileBytes || !utf8.ValidString(text) {
		return data, errors.New("use a UTF-8 CSV of at most 256 KiB")
	}
	reader := csv.NewReader(strings.NewReader(strings.TrimPrefix(text, "\uFEFF")))
	header, err := reader.Read()
	if err != nil {
		return data, errors.New("missing or invalid CSV header")
	}
	index := map[string]int{}
	for i, value := range header {
		key := strings.ToLower(strings.TrimSpace(value))
		switch key {
		case "employee_id", "department", "salary":
			if _, exists := index[key]; exists {
				return data, fmt.Errorf("duplicate %s column", key)
			}
			index[key] = i
		}
	}
	if len(index) != 3 {
		return data, errors.New("expected employee_id, department and salary columns")
	}

	ids := map[string]bool{}
	for {
		record, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			var parseErr *csv.ParseError
			if errors.As(err, &parseErr) {
				return data, fmt.Errorf("invalid CSV record starting on line %d", parseErr.StartLine)
			}
			return data, errors.New("could not read CSV record")
		}
		line, _ := reader.FieldPos(0)
		if data.total.Count == maxRows {
			return data, fmt.Errorf("at most %d payroll rows are supported", maxRows)
		}
		id := strings.TrimSpace(record[index["employee_id"]])
		if id == "" || ids[id] {
			return data, fmt.Errorf("line %d needs a unique employee_id", line)
		}
		ids[id] = true
		name := strings.TrimSpace(record[index["department"]])
		if name == "" || len(name) > 120 || strings.ContainsFunc(name, unicode.IsControl) {
			return data, fmt.Errorf("line %d has an invalid department", line)
		}
		value, ok := amount(strings.TrimSpace(record[index["salary"]]))
		if !ok {
			return data, fmt.Errorf("line %d has an invalid salary. Use a nonnegative amount with up to three decimal places", line)
		}
		period := data.departments[name]
		period.Total += value
		period.Count++
		period.Rows = append(period.Rows, Row{Line: line, Amount: value})
		data.departments[name] = period
		data.total.Total += value
		data.total.Count++
	}
	if data.total.Count == 0 {
		return data, errors.New("add at least one payroll row")
	}
	return data, nil
}

func amount(s string) (int64, bool) {
	whole, fraction, hasPoint := strings.Cut(s, ".")
	if whole == "" || (hasPoint && (fraction == "" || len(fraction) > 3)) ||
		strings.ContainsFunc(whole+fraction, func(r rune) bool { return r < '0' || r > '9' }) {
		return 0, false
	}
	units, err := strconv.ParseUint(whole, 10, 32)
	if err != nil || units > 1_000_000_000 {
		return 0, false
	}
	milli, _ := strconv.ParseUint((fraction + "000")[:3], 10, 16)
	if units == 1_000_000_000 && milli != 0 {
		return 0, false
	}
	return int64(units*1000 + milli), true
}
