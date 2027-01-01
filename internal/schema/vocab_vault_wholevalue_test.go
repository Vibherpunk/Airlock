package schema

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Vibherpunk/airlock/internal/config"
	"github.com/Vibherpunk/airlock/internal/detector"
	"github.com/Vibherpunk/airlock/internal/vault"
)

// Synthetic-only regression coverage for the vaulted_value_in_readonly
// false block: a vaulted substring inside clean protocol vocabulary
// (model/mime/type) must pass, while a vocab value that is itself a
// vaulted value, and a sensitive name slug, must still block.

func walkVocabPayload(t *testing.T, sess *vault.Session, payload any) ([]byte, *WalkResult) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	redact := map[string]bool{}
	for _, c := range config.DefaultCloudRedactCategories() {
		redact[c] = true
	}
	opts := Options{
		BlockSet:  map[string]bool{detector.CatSecret: true},
		RedactSet: redact,
		Session:   sess,
	}
	out, res, err := InspectAndSanitize(raw, detector.NewEngine(nil, nil), opts)
	if err != nil {
		t.Fatalf("InspectAndSanitize: %v", err)
	}
	return out, res
}

func hasRule(res *WalkResult, rule string) bool {
	for _, f := range res.BlockFindings {
		if f.RuleID == rule {
			return true
		}
	}
	return false
}

func TestVocabVaultedSubstringPasses(t *testing.T) {
	st := vault.NewStore(time.Hour)
	t.Cleanup(st.Close)
	sess := st.Get("vocab-substring")
	// Short strings a large session vault inevitably accumulates; each
	// occurs inside the legitimate vocabulary below.
	for _, v := range []string{"spark", "contributor", "plain", "text"} {
		sess.GetOrCreate("entity", v)
	}
	payloads := map[string]any{
		"model": map[string]any{
			"model":    "muse-spark-1.3-contributor",
			"messages": []any{},
		},
		"mime": map[string]any{
			"model": "x",
			"messages": []any{map[string]any{
				"role": "user", "content_type": "text/plain", "content": "hi",
			}},
		},
		"type": map[string]any{
			"model": "x",
			"messages": []any{map[string]any{
				"role":    "user",
				"content": []any{map[string]any{"type": "input_text", "text": "hi"}},
			}},
		},
	}
	for name, payload := range payloads {
		out, res := walkVocabPayload(t, sess, payload)
		if len(res.BlockFindings) != 0 {
			t.Errorf("%s: vaulted substring blocked clean vocab: %v", name, res.BlockFindings)
		}
		if name == "model" && !strings.Contains(string(out), "muse-spark-1.3-contributor") {
			t.Errorf("model value mangled: %s", out)
		}
	}
}

func TestVocabVaultedWholeValueBlocks(t *testing.T) {
	for _, tc := range []struct {
		name    string
		vaulted string
		payload any
	}{
		{
			name:    "model",
			vaulted: "gpt-4o-mini",
			payload: map[string]any{"model": "gpt-4o-mini", "messages": []any{}},
		},
		{
			name:    "mime",
			vaulted: "text/plain",
			payload: map[string]any{
				"model": "x",
				"messages": []any{map[string]any{
					"role": "user", "content_type": "text/plain", "content": "hi",
				}},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := vault.NewStore(time.Hour)
			t.Cleanup(st.Close)
			sess := st.Get("vocab-whole-" + tc.name)
			sess.GetOrCreate("entity", tc.vaulted)
			_, res := walkVocabPayload(t, sess, tc.payload)
			if !hasRule(res, "vaulted_value_in_readonly") {
				t.Errorf("exact vaulted whole %s value passed: %v", tc.name, res.BlockFindings)
			}
		})
	}
}

func TestVocabNameSlugStillBlocksWithVaultedSubstring(t *testing.T) {
	st := vault.NewStore(time.Hour)
	t.Cleanup(st.Close)
	sess := st.Get("vocab-name-slug")
	sess.GetOrCreate("person", "jane")
	_, res := walkVocabPayload(t, sess, map[string]any{
		"model": "jane-public", "messages": []any{},
	})
	if len(res.BlockFindings) == 0 {
		t.Errorf("name slug in model passed: %v", res.BlockFindings)
	}
}

func TestVaultedWholeValueHelper(t *testing.T) {
	st := vault.NewStore(time.Hour)
	t.Cleanup(st.Close)
	st.SetFormatPreserving(true)
	sess := st.Get("vocab-helper")
	sess.GetOrCreate("email", "jane.public@acme.io")
	sess.GetOrCreate("entity", "spark")
	opts := Options{Session: sess}
	if !vaultedWholeValue(opts, "jane.public@acme.io") {
		t.Error("format-preserving whole vaulted value not detected")
	}
	if vaultedWholeValue(opts, "muse-spark-1.3-contributor") {
		t.Error("vaulted substring reported as whole value")
	}
	if vaultedWholeValue(opts, "gpt-4o-mini") {
		t.Error("unvaulted value reported as whole value")
	}
	if vaultedWholeValue(Options{}, "spark") {
		t.Error("nil session reported as whole value")
	}
}
