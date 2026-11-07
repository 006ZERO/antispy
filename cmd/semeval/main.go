// Command semeval measures the semantic tier against a REAL local model:
//
//	go run ./cmd/semeval -model qwen2.5:7b
//
// It prints what was missed, what was reported by mistake, recall, and speed.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/gju-team/antispy/internal/semantic"
	"github.com/gju-team/antispy/internal/semantic/evalset"
)

func main() {
	url := flag.String("url", "http://localhost:11434/v1", "OpenAI-compatible base URL of the local model")
	model := flag.String("model", "qwen2.5:7b", "model name")
	timeout := flag.Duration("timeout", 30*time.Second, "per-prompt timeout")
	verbose := flag.Bool("v", false, "print every prompt, not just the mistakes")
	flag.Parse()

	// MinLen 1 so every prompt in the set is judged
	tier := semantic.New(semantic.Config{BaseURL: *url, Model: *model, MinLen: 1})
	cases := evalset.Cases()

	var expected, caught, exact, padded, extras, cleanCases, cleanFlagged, errs int
	var lat []time.Duration

	// warm-up: the first call includes loading the model into the GPU
	ctx, cancel := context.WithTimeout(context.Background(), 2**timeout)
	tier.Find(ctx, "Warm up the model with Sara Haddad.")
	cancel()

	for i, c := range cases {
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		t0 := time.Now()
		fs, err := tier.Find(ctx, c.Text)
		d := time.Since(t0)
		cancel()
		if err != nil {
			errs++
			fmt.Printf("%2d ERROR %v\n    %s\n", i+1, err, c.Text)
			continue
		}
		lat = append(lat, d)

		want := map[string]bool{}
		for _, e := range c.Expected() {
			want[e] = true
		}
		got := map[string]bool{}
		for _, f := range fs {
			got[f.Value] = true
		}
		var missed, wrong []string
		for e := range want {
			switch {
			case got[e]:
				caught++
				exact++
			case coveredBy(got, e):
				// the name sits inside a longer reported span such as
				// "Dr. Yousef Mansour": the whole span is redacted, so it is protected
				caught++
				padded++
			default:
				missed = append(missed, e)
			}
		}
		for g := range got {
			if !relatesTo(g, want) {
				wrong = append(wrong, g)
			}
		}
		sort.Strings(missed)
		sort.Strings(wrong)
		expected += len(want)
		extras += len(wrong)
		if len(want) == 0 {
			cleanCases++
			if len(got) > 0 {
				cleanFlagged++
			}
		}
		if len(missed) > 0 || len(wrong) > 0 || *verbose {
			status := "ok  "
			if len(missed) > 0 || len(wrong) > 0 {
				status = "MISS"
			}
			fmt.Printf("%2d %s %4dms  %s\n", i+1, status, d.Milliseconds(), c.Text)
			if len(missed) > 0 {
				fmt.Printf("      missed:        %s\n", strings.Join(missed, " | "))
			}
			if len(wrong) > 0 {
				fmt.Printf("      false alarm:   %s\n", strings.Join(wrong, " | "))
			}
		}
	}

	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	pct := func(p float64) time.Duration {
		if len(lat) == 0 {
			return 0
		}
		return lat[int(float64(len(lat)-1)*p)]
	}
	fmt.Printf("\nmodel %s, %d prompts, %d errors\n", *model, len(cases), errs)
	if expected > 0 {
		fmt.Printf("  names/orgs covered:  %d of %d  (%.0f%%)\n", caught, expected, 100*float64(caught)/float64(expected))
		fmt.Printf("      exactly right:   %d\n", exact)
		fmt.Printf("      inside a longer span (e.g. with Dr./Mr.): %d  (still fully redacted)\n", padded)
	}
	fmt.Printf("  false alarms:        %d entities reported that should not be\n", extras)
	if cleanCases > 0 {
		fmt.Printf("  clean prompts flagged: %d of %d\n", cleanFlagged, cleanCases)
	}
	fmt.Printf("  latency:             median %dms, 95th percentile %dms\n", pct(0.5).Milliseconds(), pct(0.95).Milliseconds())
	if errs > 0 {
		os.Exit(1)
	}
}

// coveredBy reports whether some reported span contains the expected string.
func coveredBy(got map[string]bool, expected string) bool {
	for g := range got {
		if strings.Contains(g, expected) {
			return true
		}
	}
	return false
}

// relatesTo reports whether a reported span overlaps any expected string; one
// that does not is a false alarm.
func relatesTo(g string, want map[string]bool) bool {
	for e := range want {
		if strings.Contains(g, e) || strings.Contains(e, g) {
			return true
		}
	}
	return false
}
