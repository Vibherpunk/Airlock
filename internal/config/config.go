package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Mode defines how a workflow handles outbound LLM traffic.
type Mode string

const (
	// ModeCloudGated allows cloud inference only after passing all hard-block detectors
	// and redacting configured reversible PII/entity categories.
	ModeCloudGated Mode = "cloud_gated"

	// ModeLocalOnly forces all requests onto the loopback local inference backend.
	// Never sends traffic off-machine and fails closed (503/403) if local is unavailable.
	ModeLocalOnly Mode = "local_only"

	// ModeBlockOnly allows cloud inference only if zero sensitive findings of any
	// configured class are detected (no mutation/redaction, strict pass-or-403).
	ModeBlockOnly Mode = "block_only"

	// ModeAuto automatically routes requests per turn: hard-blocking live credentials,
	// silently diverting sensitive domains (health, identity, finance, multimodal, or
	// System 1 classifier matches) to local inference, and sanitizing/restoring
	// remaining PII/entities on cloud egress.
	ModeAuto Mode = "auto"
)

// WorkflowPolicy controls enforcement for a named workflow.
type WorkflowPolicy struct {
	Mode                  Mode     `json:"mode"`
	BlockCategories       []string `json:"block_categories"`
	RedactCategories      []string `json:"redact_categories"`
	LocalDivertCategories []string `json:"local_divert_categories,omitempty"`
	AllowMultimodal       bool     `json:"allow_multimodal"`
	BlockSecretsOnLocal   bool     `json:"block_secrets_on_local"`
	LocalModelOverride    string   `json:"local_model_override,omitempty"`
}

// LocalBackend configures the loopback-only local LLM server (e.g. oMLX / llama.cpp / Ollama).
type LocalBackend struct {
	BaseURL      string `json:"base_url"`
	DefaultModel string `json:"default_model"`
	APIKeyFile   string `json:"api_key_file,omitempty"`
}

// CustomEntity maps a literal sensitive string (name, LLC, property, account alias) to a category.
type CustomEntity struct {
	Value    string `json:"value"`
	Category string `json:"category"` // e.g. "entity", "person", "address", "path"
	Action   string `json:"action"`   // "redact" (default) or "block"
}

// Policy is the root Airlock configuration loaded from policy.json.
type Policy struct {
	Enabled            *bool                     `json:"enabled,omitempty"`
	ListenAddr         string                    `json:"listen_addr"`
	ExtraHosts         []string                  `json:"extra_allowed_hosts,omitempty"` // e.g. ["host.docker.internal"] for containerized Amuse
	RequireAuth        bool                      `json:"require_auth"`
	AuthTokenFile      string                    `json:"auth_token_file,omitempty"`
	AuditLogPath       string                    `json:"audit_log_path"`
	MaxBodyBytes       int64                     `json:"max_body_bytes"`
	MaxConcurrent      int                       `json:"max_concurrent_requests"`
	SessionTTLSecs         int                       `json:"session_ttl_seconds"`
	FormatPreservingTokens bool                      `json:"format_preserving_tokens,omitempty"`
	EnableLocalNER         bool                      `json:"enable_local_ner,omitempty"`
	EnableSystem1Router    bool                      `json:"enable_system1_router,omitempty"`
	VaultPersistPath       string                    `json:"vault_persist_path,omitempty"`
	VaultKeyPath           string                    `json:"vault_key_path,omitempty"`
	DefaultWorkflow        string                    `json:"default_workflow"`
	CloudModelOverride string                    `json:"cloud_model_override,omitempty"`
	ReasoningEffort    string                    `json:"reasoning_effort,omitempty"` // "", "low", "medium", "high"
	DisabledProviders  []string                  `json:"disabled_providers,omitempty"`
	Local              LocalBackend              `json:"local"`
	Upstreams          map[string]string         `json:"upstreams"`
	Workflows          map[string]WorkflowPolicy `json:"workflows"`
	CustomEntities     []CustomEntity            `json:"custom_entities"`
	SensitivePaths     []string                  `json:"sensitive_paths"`
}

// IsEnabled returns true unless policy explicitly sets enabled=false (fail-closed default).
func (p *Policy) IsEnabled() bool {
	return p.Enabled == nil || *p.Enabled
}

// IsProviderDisabled returns true if provider is listed in DisabledProviders.
func (p *Policy) IsProviderDisabled(name string) bool {
	return containsStr(p.DisabledProviders, strings.ToLower(name))
}

// DefaultPath returns ~/.config/airlock/policy.json.
func DefaultPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "airlock", "policy.json")
}

// Save writes Policy atomically with 0600 permissions.
func (p *Policy) Save(path string) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if path == "" {
		path = DefaultPath()
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".airlock-policy-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, path)
}

// DefaultCloudBlockCategories returns the categories hard-blocked on cloud_gated workflows.
func DefaultCloudBlockCategories() []string {
	return []string{"secret"}
}

// DefaultCloudRedactCategories returns the categories reversibly redacted on cloud_gated workflows.
func DefaultCloudRedactCategories() []string {
	return []string{
		"pii_contact",
		"entity",
		"person",
		"org",
		"product",
		"project",
		"address",
		"path",
		"identity",
		"health",
		"finance",
		"finance_card",
		"finance_account",
		"secret_heuristic",
		"secret_assignment",
	}
}

// DefaultAutoDivertCategories returns categories that auto-divert to local inference in ModeAuto.
func DefaultAutoDivertCategories() []string {
	return []string{"identity", "health", "finance"}
}

func defaultAutoWorkflow() WorkflowPolicy {
	return WorkflowPolicy{
		Mode:                  ModeAuto,
		BlockCategories:       DefaultCloudBlockCategories(),
		RedactCategories:      DefaultCloudRedactCategories(),
		LocalDivertCategories: DefaultAutoDivertCategories(),
		AllowMultimodal:       false,
		BlockSecretsOnLocal:   true,
	}
}

func defaultCloudGatedWorkflow() WorkflowPolicy {
	return WorkflowPolicy{
		Mode:                ModeCloudGated,
		BlockCategories:     DefaultCloudBlockCategories(),
		RedactCategories:    DefaultCloudRedactCategories(),
		AllowMultimodal:     false,
		BlockSecretsOnLocal: true,
	}
}

func defaultLocalOnlyWorkflow() WorkflowPolicy {
	return WorkflowPolicy{
		Mode:                ModeLocalOnly,
		BlockCategories:     []string{"secret"},
		RedactCategories:    nil,
		AllowMultimodal:     true,
		BlockSecretsOnLocal: true,
	}
}

// DefaultPolicy returns a hardened fail-closed default policy tailored for
// Amuse/Muse, Goose, and Hermes across coding, accounting, personal, health, identity, and finance.
// Note: Local cloud-capable CLI bridges (such as :8011 antigravity_bridge running with filesystem tools)
// are intentionally excluded from default upstreams because an HTTP proxy cannot inspect files
// that a downstream agent reads directly from disk.
func DefaultPolicy() *Policy {
	home, _ := os.UserHomeDir()
	auditPath := filepath.Join(home, ".local", "state", "airlock", "audit.jsonl")
	tokenPath := filepath.Join(home, ".config", "airlock", "gate.token")

	return &Policy{
		ListenAddr:      "127.0.0.1:8440",
		RequireAuth:     false,
		AuthTokenFile:   tokenPath,
		AuditLogPath:    auditPath,
		MaxBodyBytes:    10 * 1024 * 1024, // 10 MiB hard cap
		MaxConcurrent:          64,
		SessionTTLSecs:         7200, // 2 hours TTL
		FormatPreservingTokens: true,
		VaultPersistPath:       filepath.Join(home, ".local", "state", "airlock", "vault.enc"),
		VaultKeyPath:           filepath.Join(home, ".config", "airlock", "vault.key"),
		DefaultWorkflow:        "coding",
		Local: LocalBackend{
			BaseURL:      "http://127.0.0.1:8000",
			DefaultModel: "Qwen3.6-35B-A3B-oQ3e-mtp",
		},
		Upstreams: map[string]string{
			"openai":     "https://api.openai.com",
			"openrouter": "https://openrouter.ai",
			"anthropic":  "https://api.anthropic.com",
			"gemini":     "https://generativelanguage.googleapis.com",
			"opencode":   "https://opencode.ai/zen/go",
			"meta":       "https://api.meta.ai",
			"cliproxy":   "http://127.0.0.1:8317",
			"local":      "http://127.0.0.1:8000",
		},
		Workflows: map[string]WorkflowPolicy{
			"coding":           defaultAutoWorkflow(),
			"personal":         defaultAutoWorkflow(),
			"accounting-cloud": defaultCloudGatedWorkflow(),
			"personal-cloud":   defaultCloudGatedWorkflow(),
			"accounting":       defaultLocalOnlyWorkflow(),
			"finance":          defaultLocalOnlyWorkflow(),
			"health":           defaultLocalOnlyWorkflow(),
			"identity":         defaultLocalOnlyWorkflow(),
		},
		CustomEntities: []CustomEntity{},
		SensitivePaths: []string{
			".env",
			".ssh/",
			".aws/",
			".gnupg/",
			"secrets.yaml",
			"credentials.json",
		},
	}
}

// Load reads policy.json if present, otherwise returns DefaultPolicy.
// If the JSON file defines "upstreams" or "workflows", those maps REPLACE the defaults
// rather than merging on top, so operators can strictly remove cloud upstreams/workflows.
func Load(path string, explicit bool) (*Policy, error) {
	if path == "" {
		home, _ := os.UserHomeDir()
		path = filepath.Join(home, ".config", "airlock", "policy.json")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !explicit {
			p := DefaultPolicy()
			return p, p.Validate()
		}
		return nil, fmt.Errorf("load policy %s: %w", path, err)
	}

	// Detect top-level map keys present in user JSON so maps replace rather than merge.
	var rawKeys map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawKeys); err != nil {
		return nil, fmt.Errorf("parse policy %s: %w", path, err)
	}

	p := DefaultPolicy()
	if _, hasUpstreams := rawKeys["upstreams"]; hasUpstreams {
		p.Upstreams = nil
	}
	if _, hasWorkflows := rawKeys["workflows"]; hasWorkflows {
		p.Workflows = nil
	}
	if _, hasPaths := rawKeys["sensitive_paths"]; hasPaths {
		p.SensitivePaths = nil
	}
	if _, hasEntities := rawKeys["custom_entities"]; hasEntities {
		p.CustomEntities = nil
	}

	if err := json.Unmarshal(data, p); err != nil {
		return nil, fmt.Errorf("parse policy %s: %w", path, err)
	}
	if p.MaxConcurrent <= 0 {
		p.MaxConcurrent = 64
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("invalid policy %s: %w", path, err)
	}
	return p, nil
}

// Validate enforces structural security invariants on Policy.
func (p *Policy) Validate() error {
	if p.ListenAddr == "" {
		return errors.New("listen_addr must be set")
	}
	host := p.ListenAddr
	if h, _, err := net.SplitHostPort(p.ListenAddr); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if !isLoopbackHost(host) {
		return fmt.Errorf("listen_addr %q must bind strictly to loopback (127.0.0.1, localhost, or ::1)", p.ListenAddr)
	}
	if p.MaxBodyBytes <= 0 || p.MaxBodyBytes > 100*1024*1024 {
		return fmt.Errorf("max_body_bytes must be between 1 and 100MiB, got %d", p.MaxBodyBytes)
	}
	if p.MaxConcurrent <= 0 || p.MaxConcurrent > 1024 {
		return fmt.Errorf("max_concurrent_requests must be between 1 and 1024, got %d", p.MaxConcurrent)
	}
	if p.SessionTTLSecs < 60 {
		return fmt.Errorf("session_ttl_seconds must be >= 60, got %d", p.SessionTTLSecs)
	}
	if p.ReasoningEffort != "" && p.ReasoningEffort != "low" && p.ReasoningEffort != "medium" && p.ReasoningEffort != "high" {
		return fmt.Errorf("reasoning_effort must be '', 'low', 'medium', or 'high', got %q", p.ReasoningEffort)
	}
	if _, ok := p.Workflows[p.DefaultWorkflow]; !ok {
		return fmt.Errorf("default_workflow %q not found in workflows", p.DefaultWorkflow)
	}
	if err := validateLoopbackURL(p.Local.BaseURL); err != nil {
		return fmt.Errorf("local.base_url: %w", err)
	}
	for name, rawURL := range p.Upstreams {
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("upstream %q has invalid URL %q", name, rawURL)
		}
		if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
			return fmt.Errorf("upstream %q uses plaintext http for non-loopback host %q", name, u.Hostname())
		}
	}
	for wfName, wf := range p.Workflows {
		switch wf.Mode {
		case ModeCloudGated, ModeLocalOnly, ModeBlockOnly, ModeAuto:
		default:
			return fmt.Errorf("workflow %q has unknown mode %q", wfName, wf.Mode)
		}
		if wf.Mode != ModeLocalOnly && !containsStr(wf.BlockCategories, "secret") {
			return fmt.Errorf("workflow %q allows cloud egress but does not block 'secret' category", wfName)
		}
		if containsStr(wf.RedactCategories, "secret") {
			return fmt.Errorf("workflow %q attempts to redact 'secret'; secrets must always hard-block", wfName)
		}
	}
	return nil
}

func (p *Policy) SessionTTL() time.Duration {
	return time.Duration(p.SessionTTLSecs) * time.Second
}

func validateLoopbackURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid URL %q", raw)
	}
	if !isLoopbackHost(u.Hostname()) {
		return fmt.Errorf("must point to a loopback address, got %q", u.Hostname())
	}
	return nil
}

func isLoopbackHost(h string) bool {
	h = strings.ToLower(strings.Trim(h, "[]"))
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
