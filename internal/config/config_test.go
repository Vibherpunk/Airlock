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
