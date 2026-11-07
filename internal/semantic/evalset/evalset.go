// Package evalset holds a small labelled set of prompts (fake data only) used
// to MEASURE how well the semantic tier works with a real model.
package evalset

import (
	"bufio"
	_ "embed"
	"encoding/json"
	"strings"
)

//go:embed eval.jsonl
var raw string

type Case struct {
	Text   string   `json:"text"`
	People []string `json:"people"`
	Orgs   []string `json:"orgs"`
}

// Expected returns every string the tier should report for this prompt.
func (c Case) Expected() []string { return append(append([]string{}, c.People...), c.Orgs...) }

// Cases parses the embedded set. The data is checked by a test, so it panics
// only if someone breaks the file.
func Cases() []Case {
	var out []Case
	sc := bufio.NewScanner(strings.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var c Case
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			panic("evalset: bad line: " + err.Error())
		}
		out = append(out, c)
	}
	return out
}
