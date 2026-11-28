package main

import (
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
