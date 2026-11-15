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

func TestListenerAuthentication(t *testing.T) {
	for _, tc := range []struct {
		listen, client, operator string
		allowed                  bool
	}{
		{"127.0.0.1:8080", "", "", true},
		{"[::1]:8080", "", "", true},
		{":8080", "", "", false},
		{"0.0.0.0:8080", "", "", false},
		{"0.0.0.0:8080", "client", "", false},
		{"0.0.0.0:8080", "same", "same", false},
		{"0.0.0.0:8080", "client", "operator", true},
	} {
		t.Run(tc.listen+"/"+tc.client+"/"+tc.operator, func(t *testing.T) {
			t.Setenv("ANTISPY_LISTEN", tc.listen)
			t.Setenv("ANTISPY_CLIENT_TOKEN", tc.client)
			t.Setenv("ANTISPY_OPERATOR_TOKEN", tc.operator)
			if _, err := LoadConfig(""); (err == nil) != tc.allowed {
				t.Fatalf("unexpected startup result: %v", err)
			}
		})
	}
}
