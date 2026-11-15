package audit

import "testing"

func TestResetClearsCountersAndList(t *testing.T) {
	l, _ := New("")
	l.Add(Event{Action: "REDACT", Route: "cloud", Entities: map[string]int{"PHONE": 2}, Total: 2, DetectMicros: 40})
	l.Add(Event{Action: "BLOCK", Route: "none", Entities: map[string]int{"PRIVATE_KEY": 1}, Total: 1, OutAction: "BLOCK", OutEntities: map[string]int{"API_KEY": 1}})
	if s := l.Stats(); s.Requests != 2 || s.EntitiesProtected != 3 || s.OutputThreats != 1 {
		t.Fatalf("before reset: %+v", s)
	}
	l.Reset()
	s := l.Stats()
	if s.Requests != 0 || s.EntitiesProtected != 0 || s.OutputThreats != 0 || s.OutputBlocked != 0 || s.AvgDetectMicros != 0 || s.MaxDetectMicros != 0 || len(s.ByAction) != 0 {
		t.Fatalf("after reset: %+v", s)
	}
	if len(l.Recent(10)) != 0 {
		t.Fatal("recent list not cleared")
	}
	l.Add(Event{Action: "ALLOW", Route: "cloud"}) // still usable
	if l.Stats().Requests != 1 {
		t.Fatal("log unusable after reset")
	}
}

func TestConfiguredRecentLimit(t *testing.T) {
	l, _ := NewWithLimit("", 2)
	for _, action := range []string{"ALLOW", "REDACT", "BLOCK"} {
		l.Add(Event{Action: action})
	}
	recent := l.Recent(10)
	if len(recent) != 2 || recent[0].Action != "BLOCK" || recent[1].Action != "REDACT" {
		t.Fatalf("unexpected retained events: %+v", recent)
	}
	if l.Stats().Requests != 3 {
		t.Fatal("aggregate counts should include evicted events")
	}
}
