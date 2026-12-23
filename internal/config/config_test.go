package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadReplacesDefaultMapsInsteadOfMerging(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	raw := `{
  "listen_addr": "[::1]:8440",
  "default_workflow": "finance",
  "upstreams": {
    "local": "http://127.0.0.1:8000"
  },
  "workflows": {
    "finance": {
      "mode": "local_only",
      "block_categories": ["secret"],
      "block_secrets_on_local": true
    }
  }
}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := Load(path, true)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if _, hasOpenAI := p.Upstreams["openai"]; hasOpenAI {
		t.Fatalf("default upstream 'openai' leaked into user policy! %+v", p.Upstreams)
	}
	if _, hasCoding := p.Workflows["coding"]; hasCoding {
		t.Fatalf("default workflow 'coding' leaked into user policy! %+v", p.Workflows)
	}
}

// Intent (SCR-2140 follow-on): the CLIProxyAPI relay ships as a default
// loopback upstream so Muse relay traffic can pass the gate out of the box.
func TestDefaultPolicyShipsCliproxyUpstream(t *testing.T) {
	p := DefaultPolicy()
	got, ok := p.Upstreams["cliproxy"]
	if !ok {
		t.Fatalf("default policy missing cliproxy upstream: %+v", p.Upstreams)
	}
	if got != "http://127.0.0.1:8317" {
		t.Fatalf("cliproxy upstream = %q, want loopback relay on 8317", got)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("default policy with cliproxy must validate: %v", err)
	}
}
