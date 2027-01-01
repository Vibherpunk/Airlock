package proxy

import (
	"strings"
	"testing"
)

// H5 defense-in-depth: audit rule/category keys and multimodal kinds are
// sanitized at log time even if a client-controlled string reaches them.
func TestSanitizeAuditCountsAndKinds(t *testing.T) {
	in := map[string]int{
		"secret_jwt":                   1,
		"blockctx_content":             2,
		"blockctx_key_sha256_abc_len9": 1,
		"blockctx_jane.public@acme.io": 3,
		"Jane Public":                  1,
		strings.Repeat("k", 2000):      1,
		"custom_entity:person":         1,
	}
	out := sanitizeAuditCounts(in)
	for k := range out {
		if strings.Contains(k, "jane") || strings.Contains(k, "Jane") || strings.Contains(k, "@") {
			t.Errorf("client-controlled audit key leaked: %q", k)
		}
		if len(k) > 64 {
			t.Errorf("audit key unbounded: len=%d", len(k))
		}
	}
	if out["secret_jwt"] != 1 || out["blockctx_content"] != 2 || out["custom_entity:person"] != 1 {
		t.Errorf("legit audit keys mangled: %v", out)
	}

	kinds := sanitizeAuditKinds([]string{
		"image", "mimeType:image/png", "media_type:application/pdf",
		"mimeType:Jane Public <jane.public@acme.io>", strings.Repeat("a", 500),
	})
	for _, k := range kinds {
		if strings.Contains(k, "Jane") || strings.Contains(k, "@") || len(k) > 80 {
			t.Errorf("multimodal kind leaked/unbounded: %q", k)
		}
	}
	joined := strings.Join(kinds, ",")
	if !strings.Contains(joined, "mimeType:image/png") {
		t.Errorf("legit mime kind mangled: %v", kinds)
	}
}

// Held-out round 2: slug-shaped client strings must not pass the audit
// sanitizer verbatim, and mime slug subtypes collapse via allowlist.
func TestSanitizeAuditSlugKeysHashed(t *testing.T) {
	in := map[string]int{
		"x-marcus-webb":             1,
		"marcus_webb":               1,
		"jane_public":               1,
		"application/x-marcus-webb": 1,
		"secret_jwt":                2,
		"b64:pii_email":             1,
		"b64:b64:pii_email":         1,
		"blockctx_model":            1,
		"blockctx_marcus-webb":      1,
		"custom_entity:person":      1,
		"custom_entity:marcus":      1,
		"person":                    1,
	}
	out := sanitizeAuditCounts(in)
	for k := range out {
		if strings.Contains(k, "marcus") || strings.Contains(k, "webb") || strings.Contains(k, "jane") {
			t.Errorf("slug audit key leaked verbatim: %q (all %v)", k, out)
		}
	}
	for _, want := range []string{"secret_jwt", "b64:pii_email", "b64:b64:pii_email",
		"blockctx_model", "custom_entity:person", "person"} {
		if out[want] == 0 {
			t.Errorf("allowlisted audit key %q lost: %v", want, out)
		}
	}

	kinds := sanitizeAuditKinds([]string{
		"media_type:application/x-marcus-webb",
		"mimeType:image/x-marcus-webb",
		"data:application/x-marcus-webb",
		"media_type:application/pdf",
		"image",
		"marcus-webb",
	})
	joined := strings.Join(kinds, ",")
	if strings.Contains(joined, "marcus") || strings.Contains(joined, "webb") {
		t.Errorf("mime slug kind leaked: %v", kinds)
	}
	if !strings.Contains(joined, "media_type:application/other") ||
		!strings.Contains(joined, "media_type:application/pdf") {
		t.Errorf("mime kinds mangled: %v", kinds)
	}
}

// Architect round 4: unknown-but-clean vocabulary that passed
// scan-and-pass inversion is counted by kind in audit, never by value.
func TestAuditUnknownVocabCounts(t *testing.T) {
	out := sanitizeAuditCounts(map[string]int{
		"unknown_vocab_passed_mime":         2,
		"unknown_vocab_passed_type":         1,
		"unknown_vocab_passed_model":        3,
		"unknown_vocab_passed_other":        1,
		"application/vnd.unknownthing+json": 1,
	})
	for _, k := range []string{
		"unknown_vocab_passed_mime", "unknown_vocab_passed_type",
		"unknown_vocab_passed_model", "unknown_vocab_passed_other",
	} {
		if out[k] == 0 {
			t.Errorf("unknown vocab audit key %q lost: %v", k, out)
		}
	}
	for k := range out {
		if strings.Contains(k, "unknownthing") {
			t.Errorf("unknown vocab value leaked into audit key: %q", k)
		}
	}
	kinds := sanitizeAuditKinds([]string{
		"data:application/vnd.unknownthing+json",
		"data:application/vnd.github+json",
		"mimeType:text/x-unknownthing",
	})
	joined := strings.Join(kinds, ",")
	if strings.Contains(joined, "unknownthing") {
		t.Errorf("unknown mime kind leaked: %v", kinds)
	}
	if !strings.Contains(joined, "data:application/other") ||
		!strings.Contains(joined, "data:application/vnd.github+json") ||
		!strings.Contains(joined, "mimeType:text/other") {
		t.Errorf("mime audit kinds mangled: %v", kinds)
	}
}
