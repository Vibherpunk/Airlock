package schema

import (
	"strings"
	"testing"
)

// Synthetic-only round-7 walker coverage. Every value invented.

// Old single-digit and mixed-separator DOB suffixes block in
// the read-only model field and redact in ordinary text; the
// recent-year single-digit and mixed forms are dated model
// IDs and pass in both.
func TestRound7SingleDigitMixedModelDateModelAndText(t *testing.T) {
	for _, model := range []string{
		"19_7_1984", "1984_7_19", "1984.7.19", "1984-07_19",
		"gpt-4.1_1984_7_19", "gpt-4.1.1984.7.19",
		"gpt-4.1-1984-7-19", "gpt-4.1_19_7_1984",
		"gpt-4.1.19.7.1984", "gpt-4.1-1984-07_19",
		"gpt-4.1_1984-07-19",
	} {
		out, res, _ := walkPayload(t, map[string]any{
			"model": model, "messages": []any{}})
		if len(res.BlockFindings) == 0 {
			t.Errorf("old single-digit/mixed model %q passed: %s", model, out)
		}
		out, res, _ = walkPayload(t, map[string]any{
			"model": "x",
			"messages": []any{map[string]any{
				"role": "user", "content": "use " + model + " please"}}})
		if strings.Contains(string(out), "1984") ||
			(len(res.BlockFindings) == 0 && res.RedactedCount == 0) {
			t.Errorf("old single-digit/mixed token in text %q leaked: %s", model, out)
		}
	}
	for _, model := range []string{
		"gpt-4.1_2025_4_14", "gpt-4.1.2025.4.14",
		"gpt-4.1-2025-4-14", "gpt-4.1-2025_04-14",
		"gpt-4.1_2025_04_14",
	} {
		out, res, _ := walkPayload(t, map[string]any{
			"model": model, "messages": []any{}})
		if len(res.BlockFindings) != 0 || res.RedactedCount != 0 ||
			!strings.Contains(string(out), model) {
			t.Errorf("recent single-digit/mixed model %q blocked/mangled: %v %d %s",
				model, res.BlockFindings, res.RedactedCount, out)
		}
		out, res, _ = walkPayload(t, map[string]any{
			"model": "x",
			"messages": []any{map[string]any{
				"role": "user", "content": "use " + model + " please"}}})
		if len(res.BlockFindings) != 0 || res.RedactedCount != 0 ||
			!strings.Contains(string(out), model) {
			t.Errorf("recent single-digit/mixed model in text %q blocked/mangled: %v %d %s",
				model, res.BlockFindings, res.RedactedCount, out)
		}
	}
}

// Version shapes and version-labelled forms in ordinary text
// forward clean.
func TestRound7VersionShapesTextPass(t *testing.T) {
	for _, text := range []string{
		"upgrade to v4_1_2025 today",
		"version 19_7_1984 is out",
		"version_1984-07_19 notes",
		"release 01.02.03.04 notes",
	} {
		out, res, _ := walkPayload(t, map[string]any{
			"model": "x",
			"messages": []any{map[string]any{
				"role": "user", "content": text}}})
		if len(res.BlockFindings) != 0 || res.RedactedCount != 0 ||
			!strings.Contains(string(out), text) {
			t.Errorf("version shape/label text %q blocked/mangled: %v %d %s",
				text, res.BlockFindings, res.RedactedCount, out)
		}
	}
}
