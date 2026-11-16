// Package audit records what the proxy did. It stores entity TYPES and COUNTS
// only - never the sensitive values - so the log cannot become a leak itself.
package audit

import (
	"encoding/json"
	"log"
	"os"
	"sync"
	"time"
)

type Event struct {
	Time         time.Time      `json:"time"`
	User         string         `json:"user"`
	Action       string         `json:"action"`
	Route        string         `json:"route"` // cloud | local | none
	Delivery     string         `json:"delivery,omitempty"`
	Entities     map[string]int `json:"entities"`
	Total        int            `json:"total"`
	DetectMicros int64          `json:"detect_us"`
	// SemanticMillis is the time spent asking the local model about names
	// (0 when the tier is off or was skipped). DetectMicros covers the fast rules only.
	SemanticMillis int64  `json:"semantic_ms,omitempty"`
	TotalMillis    int64  `json:"total_ms"`
	Status         int    `json:"status"`
	Stream         bool   `json:"stream"`
	Reason         string `json:"reason,omitempty"`
	// Reply side: what the output scanner did to the model's answer.
	OutAction   string         `json:"out_action,omitempty"` // REDACT | BLOCK | "" (clean)
	OutEntities map[string]int `json:"out_entities,omitempty"`
}

type Stats struct {
	Requests          int            `json:"requests"`
	ByAction          map[string]int `json:"by_action"`
	ByRoute           map[string]int `json:"by_route"`
	ByEntity          map[string]int `json:"by_entity"`
	EntitiesProtected int            `json:"entities_protected"`
	OutputThreats     int            `json:"output_threats"` // sensitive items stopped in replies
	OutputBlocked     int            `json:"output_blocked"` // replies withheld entirely
	AvgDetectMicros   float64        `json:"avg_detect_us"`
	MaxDetectMicros   int64          `json:"max_detect_us"`
}

const ringSize = 500

type Log struct {
	mu        sync.Mutex
	ring      []Event
	limit     int
	file      *os.File
	stats     Stats
	detectSum int64
}

// New opens the optional JSONL file ("" keeps everything in memory only).
func New(path string) (*Log, error) {
	return NewWithLimit(path, 0)
}

// NewWithLimit sets the maximum number of recent in-memory events.
func NewWithLimit(path string, limit int) (*Log, error) {
	if limit <= 0 {
		limit = ringSize
	}
	l := &Log{limit: limit, stats: Stats{ByAction: map[string]int{}, ByRoute: map[string]int{}, ByEntity: map[string]int{}}}
	if path != "" {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return l, err // usable in-memory log is still returned
		}
		l.file = f
	}
	return l, nil
}

func (l *Log) Add(e Event) {
	if e.Entities == nil {
		e.Entities = map[string]int{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.ring) == l.limit {
		copy(l.ring, l.ring[1:])
		l.ring = l.ring[:l.limit-1]
	}
	l.ring = append(l.ring, e)

	s := &l.stats
	s.Requests++
	s.ByAction[e.Action]++
	s.ByRoute[e.Route]++
	for t, n := range e.Entities {
		s.ByEntity[t] += n
	}
	if e.Action != "ALLOW" {
		s.EntitiesProtected += e.Total
	}
	for _, n := range e.OutEntities {
		s.OutputThreats += n
	}
	if e.OutAction == "BLOCK" {
		s.OutputBlocked++
	}
	l.detectSum += e.DetectMicros
	if e.DetectMicros > s.MaxDetectMicros {
		s.MaxDetectMicros = e.DetectMicros
	}
	if l.file != nil {
		if b, err := json.Marshal(e); err == nil {
			if _, err := l.file.Write(append(b, '\n')); err != nil {
				log.Printf("audit: write failed: %v", err)
			}
		}
	}
}

// Recent returns up to n events, newest first.
func (l *Log) Recent(n int) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Event, 0, n)
	for i := len(l.ring) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, l.ring[i])
	}
	return out
}

func (l *Log) Stats() Stats {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.stats
	s.ByAction = cp(l.stats.ByAction)
	s.ByRoute = cp(l.stats.ByRoute)
	s.ByEntity = cp(l.stats.ByEntity)
	if s.Requests > 0 {
		s.AvgDetectMicros = float64(l.detectSum) / float64(s.Requests)
	}
	return s
}

func cp(m map[string]int) map[string]int {
	o := make(map[string]int, len(m))
	for k, v := range m {
		o[k] = v
	}
	return o
}

// Reset clears the in-memory counters and the recent-requests list, for a clean
// start of a demo. The optional JSONL file is an append-only record and is left alone.
func (l *Log) Reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ring = nil
	l.detectSum = 0
	l.stats = Stats{ByAction: map[string]int{}, ByRoute: map[string]int{}, ByEntity: map[string]int{}}
}
