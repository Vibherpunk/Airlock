package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vibherpunk/airlock/internal/config"
)

func TestMergeEnvReplacingRemovesExistingAndUnsetKeys(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"OPENAI_HOST=https://api.openai.com",
		"OPENROUTER_HOST=https://openrouter.ai",
		"ANTHROPIC_HOST=https://api.anthropic.com",
		"KEEP_ME=1",
	}
	overrides, unsetKeys, err := buildHarnessEnv("goose", "finance", config.ModeLocalOnly, "127.0.0.1:8440")
	if err != nil {
		t.Fatal(err)
	}
	merged := mergeEnvReplacing(base, overrides, unsetKeys)
	seenOpenAI := 0
	for _, kv := range merged {
		if strings.HasPrefix(kv, "OPENAI_HOST=") {
			seenOpenAI++
			if !strings.Contains(kv, "127.0.0.1:8440") {
				t.Fatalf("stale OPENAI_HOST survived merge: %s", kv)
			}
		}
		if strings.HasPrefix(kv, "ANTHROPIC_HOST=") {
			t.Fatalf("cloud ANTHROPIC_HOST was NOT stripped on local_only wrap: %s", kv)
		}
	}
	if seenOpenAI != 1 {
		t.Fatalf("expected exactly 1 OPENAI_HOST entry, got %d (%v)", seenOpenAI, merged)
	}
}

func TestBuildHarnessEnvRejectsUnknownHarnessAndSeparatesAmuseMuse(t *testing.T) {
	if _, _, err := buildHarnessEnv("gose", "coding", config.ModeCloudGated, "127.0.0.1:8440"); err == nil {
		t.Fatalf("expected error on unknown harness typo 'gose'")
	}
	hermesEnv, _, err := buildHarnessEnv("hermes", "coding", config.ModeCloudGated, "127.0.0.1:8440")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(hermesEnv, "\n")
	for _, want := range []string{"CUSTOM_BASE_URL=", "OPENCODE_GO_BASE_URL=", "OPENROUTER_BASE_URL=", "GEMINI_BASE_URL="} {
		if !strings.Contains(joined, want) {
			t.Errorf("hermes env missing %s:\n%s", want, joined)
		}
	}
	amuseEnv, _, err := buildHarnessEnv("amuse", "finance", config.ModeLocalOnly, "127.0.0.1:8440")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(amuseEnv, "\n"), "AMUSE_LLM_API=chat_completions") {
		t.Fatalf("amuse local_only env missing AMUSE_LLM_API=chat_completions: %v", amuseEnv)
	}
	museEnv, _, err := buildHarnessEnv("muse", "coding", config.ModeCloudGated, "127.0.0.1:8440")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(museEnv, "\n"), "META_API_BASE_URL") {
		t.Fatalf("muse env should not emit non-existent META_API_BASE_URL: %v", museEnv)
	}
}

func TestCmdVaultStageResolvePurge(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "policy.json")
	vPath := filepath.Join(dir, "vault.enc")
	kPath := filepath.Join(dir, "vault.key")
	rawCfg := `{
  "listen_addr": "127.0.0.1:8440",
  "audit_log_path": "` + filepath.Join(dir, "audit.jsonl") + `",
  "max_body_bytes": 1048576,
  "max_concurrent_requests": 8,
  "session_ttl_seconds": 3600,
  "format_preserving_tokens": true,
  "vault_persist_path": "` + vPath + `",
  "vault_key_path": "` + kPath + `",
  "default_workflow": "coding",
  "local": {"base_url": "http://127.0.0.1:8000", "default_model": "local"},
  "upstreams": {"local": "http://127.0.0.1:8000"},
  "workflows": {"coding": {"mode": "cloud_gated", "block_categories": ["secret"], "redact_categories": ["pii_contact"]}}
}`
	if err := os.WriteFile(cfgPath, []byte(rawCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// Refuse staging 'secret' category.
	if err := cmdVault([]string{"stage", "--config", cfgPath, "--category", "secret", "--value", "sk_live_123"}); err == nil {
		t.Fatalf("expected error staging secret category")
	}

	// Stage, resolve, and purge an email handle.
	if err := cmdVault([]string{"stage", "--config", cfgPath, "--session", "s1", "--category", "pii_contact", "--value", "adam@acme.io"}); err != nil {
		t.Fatalf("stage failed: %v", err)
	}
	st, err := openPersistentVault(cfgPath, false)
	if err != nil {
		t.Fatal(err)
	}
	got := st.ResolveAll("s1", "Send to contact_01@example.com")
	st.Close()
	if got != "Send to adam@acme.io" {
		t.Fatalf("expected resolved email, got %q", got)
	}
	if err := cmdVault([]string{"purge", "--config", cfgPath, "--session", "s1"}); err != nil {
		t.Fatalf("purge failed: %v", err)
	}
	st2, err := openPersistentVault(cfgPath, false)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if st2.ActiveSessions() != 0 {
		t.Fatalf("expected 0 active sessions after purge")
	}
}
