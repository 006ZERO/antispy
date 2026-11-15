package gateway

import (
	"encoding/json"
	"fmt"
	"net"
	"os"

	"github.com/gju-team/antispy/internal/demosession"
	"github.com/gju-team/antispy/internal/detect"
	"github.com/gju-team/antispy/internal/policy"
)

type Config struct {
	Listen       string `json:"listen"`
	CloudBaseURL string `json:"cloud_base_url"` // OpenAI-compatible, e.g. https://api.openai.com/v1
	LocalBaseURL string `json:"local_base_url"` // e.g. http://localhost:11434/v1 (Ollama)
	LocalModel   string `json:"local_model"`    // model name to use on the local server
	// LocalMaxTokens caps how long answers from the LOCAL model may be (0 = no cap).
	// Meant for demos: a 7B model happily writes 1,000+ tokens, which is 20+ seconds.
	// A request that asks for fewer tokens keeps its own limit. Answers can be cut short.
	LocalMaxTokens   int    `json:"local_max_tokens,omitempty"`
	StrictText       bool   `json:"strict_text,omitempty"`
	MaxRequestBytes  int64  `json:"max_request_bytes,omitempty"`
	MaxInFlight      int    `json:"max_in_flight,omitempty"`
	AuditRecentLimit int    `json:"audit_recent_limit,omitempty"`
	ClientToken      string `json:"-"`
	OperatorToken    string `json:"-"`
	PublicDemo       bool   `json:"-"`
	// LocalUnavailable is what happens when policy says ROUTE_LOCAL but no
	// local server is configured: REDACT (default) or BLOCK.
	LocalUnavailable policy.Action   `json:"local_unavailable"`
	AuditFile        string          `json:"audit_file"`
	Policy           *policy.Policy  `json:"policy,omitempty"` // inbound (prompt) policy
	Output           *policy.Output  `json:"output,omitempty"` // outbound (reply) policy
	Semantic         *SemanticConfig `json:"semantic,omitempty"`
	// CustomRules are company-defined terms, patterns and markers (project code
	// names, internal URLs, "ACME RESTRICTED"). See detect.CustomRule.
	CustomRules []detect.CustomRule `json:"custom_rules,omitempty"`
	// Code controls the pasted-source-code detector.
	Code *CodeConfig `json:"code,omitempty"`
	// Classifier asks the local model whether a prompt contains a real internal
	// document (code, financial, legal, HR). Off by default.
	Classifier *SemanticConfig `json:"classifier,omitempty"`
}

// CodeConfig tunes the source-code detector (on by default).
type CodeConfig struct {
	Enabled  *bool `json:"enabled,omitempty"`   // default true
	MinLines int   `json:"min_lines,omitempty"` // code-like lines in a row needed, default 5
}

// DetectOptions converts the config into detector options.
func (c Config) DetectOptions() detect.Options {
	o := detect.Options{Custom: c.CustomRules}
	if c.Code != nil {
		o.CodeMinLines = c.Code.MinLines
		o.DisableCode = c.Code.Enabled != nil && !*c.Code.Enabled
	}
	return o
}

// SemanticConfig controls the third detection tier: the local model finds
// names and organisations that regex cannot. Off by default because it adds
// the model's latency to prompts that pass the fast rules.
type SemanticConfig struct {
	Enabled   bool   `json:"enabled"`
	BaseURL   string `json:"base_url,omitempty"`   // default: local_base_url
	Model     string `json:"model,omitempty"`      // default: local_model
	TimeoutMS int    `json:"timeout_ms,omitempty"` // total budget per request, default 4000
	MinLen    int    `json:"min_len,omitempty"`    // skip texts shorter than this, default 12
	// OnError is what happens if the tier is down or too slow:
	// ALLOW (default, the fast rules still protect), ROUTE_LOCAL or BLOCK.
	OnError policy.Action `json:"on_error,omitempty"`
}

func DefaultConfig() Config {
	return Config{
		Listen:           "127.0.0.1:8080",
		MaxRequestBytes:  4 << 20,
		MaxInFlight:      4,
		CloudBaseURL:     "https://api.openai.com/v1",
		LocalBaseURL:     "http://localhost:11434/v1",
		LocalModel:       "qwen2.5:7b",
		LocalUnavailable: policy.Redact,
		AuditFile:        "audit.jsonl",
	}
}

// LoadConfig reads an optional JSON file over the defaults, then applies
// ANTISPY_* environment overrides (handy in docker-compose).
func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return cfg, err
		}
		if err := json.Unmarshal(b, &cfg); err != nil {
			return cfg, fmt.Errorf("%s: %w", path, err)
		}
	}
	if v := os.Getenv("ANTISPY_LISTEN"); v != "" {
		cfg.Listen = v
	}
	if v := os.Getenv("ANTISPY_CLOUD_URL"); v != "" {
		cfg.CloudBaseURL = v
	}
	if v := os.Getenv("ANTISPY_LOCAL_URL"); v != "" {
		cfg.LocalBaseURL = v
	}
	if v := os.Getenv("ANTISPY_LOCAL_MODEL"); v != "" {
		cfg.LocalModel = v
	}
	if v := os.Getenv("ANTISPY_AUDIT_FILE"); v != "" {
		cfg.AuditFile = v
	}
	cfg.ClientToken = os.Getenv("ANTISPY_CLIENT_TOKEN")
	cfg.OperatorToken = os.Getenv("ANTISPY_OPERATOR_TOKEN")
	if (cfg.ClientToken == "") != (cfg.OperatorToken == "") ||
		(cfg.ClientToken != "" && cfg.ClientToken == cfg.OperatorToken) {
		return cfg, fmt.Errorf("set both ANTISPY_CLIENT_TOKEN and ANTISPY_OPERATOR_TOKEN to distinct values")
	}
	host, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return cfg, fmt.Errorf("listen must be a host:port address: %w", err)
	}
	if !net.ParseIP(host).IsLoopback() && cfg.ClientToken == "" {
		return cfg, fmt.Errorf("non-loopback listeners require ANTISPY_CLIENT_TOKEN and ANTISPY_OPERATOR_TOKEN; use a loopback IP for local access")
	}
	cfg.PublicDemo = os.Getenv("ANTISPY_PUBLIC_DEMO") == "1"
	if cfg.PublicDemo && (!net.ParseIP(host).IsLoopback() || cfg.ClientToken == "" ||
		cfg.CloudBaseURL != demosession.CloudURL || cfg.AuditFile != "") {
		return cfg, fmt.Errorf("public demo requires a loopback gateway, gateway tokens, simulated cloud, and memory-only audit")
	}
	if cfg.MaxRequestBytes < 0 || cfg.MaxRequestBytes > 8<<20 || cfg.MaxInFlight < 0 {
		return cfg, fmt.Errorf("max_request_bytes must be between 0 and 8 MiB, and max_in_flight must be nonnegative")
	}
	if cfg.AuditRecentLimit < 0 || cfg.AuditRecentLimit > 10000 {
		return cfg, fmt.Errorf("audit_recent_limit must be between 0 and 10000")
	}
	if v := os.Getenv("ANTISPY_SEMANTIC"); v == "1" || v == "true" {
		if cfg.Semantic == nil {
			cfg.Semantic = &SemanticConfig{}
		}
		cfg.Semantic.Enabled = true
	}
	if v := os.Getenv("ANTISPY_CLASSIFIER"); v == "1" || v == "true" {
		if cfg.Classifier == nil {
			cfg.Classifier = &SemanticConfig{}
		}
		cfg.Classifier.Enabled = true
	}
	if c := cfg.Classifier; c != nil {
		switch c.OnError {
		case "", policy.Allow, policy.RouteLocal, policy.Block:
		default:
			return cfg, fmt.Errorf("classifier.on_error must be ALLOW, ROUTE_LOCAL or BLOCK, got %q", c.OnError)
		}
	}
	if s := cfg.Semantic; s != nil {
		switch s.OnError {
		case "", policy.Allow, policy.RouteLocal, policy.Block:
		default:
			return cfg, fmt.Errorf("semantic.on_error must be ALLOW, ROUTE_LOCAL or BLOCK, got %q", s.OnError)
		}
	}
	if cfg.LocalUnavailable != policy.Redact && cfg.LocalUnavailable != policy.Block {
		return cfg, fmt.Errorf("local_unavailable must be REDACT or BLOCK, got %q", cfg.LocalUnavailable)
	}
	if _, err := detect.NewWithOptions(cfg.DetectOptions()); err != nil {
		return cfg, fmt.Errorf("detection: %w", err)
	}
	if cfg.Policy != nil {
		if err := cfg.Policy.Validate(); err != nil {
			return cfg, fmt.Errorf("policy: %w", err)
		}
	}
	if cfg.Output != nil {
		if err := cfg.Output.Validate(); err != nil {
			return cfg, fmt.Errorf("output: %w", err)
		}
	}
	return cfg, nil
}
