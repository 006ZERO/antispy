package gateway

import "testing"

// the shipped example must always load and validate
func TestExampleConfigLoads(t *testing.T) {
	cfg, err := LoadConfig("../../config.example.json")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Policy == nil || cfg.Output == nil || !cfg.Output.Enabled {
		t.Fatalf("policy sections missing: %+v", cfg)
	}
}
