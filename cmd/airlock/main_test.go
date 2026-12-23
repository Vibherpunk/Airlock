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

// Intent (SCR-2140 follow-on): wrapped Muse must reach Meta only through the
// gate, with contributor mode forced off; anything else fails closed.
func TestBuildMuseWrapArgsInjectsGateAndContributorOff(t *testing.T) {
	got, err := buildMuseWrapArgs([]string{"muse"}, "coding", config.ModeAuto, "127.0.0.1:8440", true)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(got, " ")
	if !strings.Contains(joined, "--base-url http://127.0.0.1:8440/h/muse/w/coding/cliproxy") {
		t.Fatalf("gate base-url not injected: %v", got)
	}
	if !strings.Contains(joined, "--contributor-mode off") {
		t.Fatalf("contributor off not injected: %v", got)
	}
}

func TestBuildMuseWrapArgsFailsClosedOnContributorOnAndForeignBaseURL(t *testing.T) {
	if _, err := buildMuseWrapArgs([]string{"muse", "--contributor-mode", "on"}, "coding", config.ModeAuto, "127.0.0.1:8440", false); err == nil {
		t.Fatal("expected fail-closed error for --contributor-mode on")
	}
	if _, err := buildMuseWrapArgs([]string{"muse", "--base-url=https://api.meta.ai"}, "coding", config.ModeAuto, "127.0.0.1:8440", false); err == nil {
		t.Fatal("expected fail-closed error for foreign --base-url")
	}
	// The gate route itself is accepted without duplicating flags.
	got, err := buildMuseWrapArgs([]string{"muse", "--base-url", "http://127.0.0.1:8440/h/muse/w/coding/cliproxy", "--contributor-mode", "off"}, "coding", config.ModeAuto, "127.0.0.1:8440", false)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(strings.Join(got, " "), "--base-url"); n != 1 {
		t.Fatalf("expected exactly one --base-url, got %v", got)
	}
}

func TestBuildMuseWrapArgsLocalOnlyRoutesLocal(t *testing.T) {
	got, err := buildMuseWrapArgs([]string{"muse"}, "health", config.ModeLocalOnly, "127.0.0.1:8440", false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(got, " "), "/h/muse/w/health/local") {
		t.Fatalf("local_only muse wrap should route to local provider: %v", got)
	}
}

func TestMuseContributorEnabledReadsSettings(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	// Realistic shape of the live ~/.config/muse/settings.json keys Airlock reads.
	if err := os.WriteFile(path, []byte(`{"provider":"meta","model":"muse-wonder-1.0","contributor_mode_enabled":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if on, found := museContributorEnabled(path); !found || !on {
		t.Fatalf("expected contributor=true found=true, got %v %v", on, found)
	}
	if err := os.WriteFile(path, []byte(`{"contributor_mode_enabled":false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if on, found := museContributorEnabled(path); !found || on {
		t.Fatalf("expected contributor=false found=true, got %v %v", on, found)
	}
	if _, found := museContributorEnabled(filepath.Join(dir, "missing.json")); found {
		t.Fatal("missing settings file must report not-found")
	}
}

// Intent (SCR-2223 Dell leg): doctor must warn loudly when a Hermes config
// points base_url straight at the relay instead of through the gate.
func TestDirectRelayBaseURLsFlagsHermesBypass(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	// Shape read from Murmur's live Hermes config on the Dell Umbrel.
	live := "model:\n  provider: 100-75-91-86-8788\n  base_url: http://100.75.91.86:8317/v1\n  model: muse-spark-1.3-contributor\nproviders:\n  - name: api.meta.ai\n    base_url: https://api.meta.ai/v1\n"
	if err := os.WriteFile(path, []byte(live), 0o600); err != nil {
		t.Fatal(err)
	}
	urls, found := directRelayBaseURLs(path, "127.0.0.1:8440")
	if !found {
		t.Fatal("expected config to be found")
	}
	if len(urls) != 2 || urls[0] != "http://100.75.91.86:8317/v1" || urls[1] != "https://api.meta.ai/v1" {
		t.Fatalf("expected both direct routes flagged, got %v", urls)
	}
	gated := "model:\n  base_url: http://127.0.0.1:8440/h/hermes/w/coding/cliproxy/v1\n"
	if err := os.WriteFile(path, []byte(gated), 0o600); err != nil {
		t.Fatal(err)
	}
	if urls, found := directRelayBaseURLs(path, "127.0.0.1:8440"); !found || len(urls) != 0 {
		t.Fatalf("gate-routed config must not be flagged, got %v found=%v", urls, found)
	}
	if _, found := directRelayBaseURLs(filepath.Join(dir, "missing.yaml"), "127.0.0.1:8440"); found {
		t.Fatal("missing config must report not-found")
	}
	candidates := hermesConfigCandidates("/home/umbrel")
	if len(candidates) != 2 || !strings.HasSuffix(candidates[1], "umbrel/app-data/murmur/data/hermes/config.yaml") {
		t.Fatalf("Murmur Umbrel Hermes config path missing from candidates: %v", candidates)
	}
}

// Review follow-up: fail-closed rejection must not depend on the Muse
// settings file being readable (contributorEnabled=false is the unreadable case).
func TestBuildMuseWrapArgsRejectsEvenWhenSettingsUnreadable(t *testing.T) {
	if _, err := buildMuseWrapArgs([]string{"muse", "--contributor-mode=on"}, "coding", config.ModeAuto, "127.0.0.1:8440", false); err == nil {
		t.Fatal("expected fail-closed error for contributor on with unreadable settings")
	}
	if _, err := buildMuseWrapArgs([]string{"muse", "--base-url", "http://127.0.0.1:8317"}, "coding", config.ModeAuto, "127.0.0.1:8440", false); err == nil {
		t.Fatal("expected fail-closed error for direct-relay base-url with unreadable settings")
	}
}
