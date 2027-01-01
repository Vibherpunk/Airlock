package schema

import (
	"strings"
	"testing"
)

// Synthetic-only round-6 walker coverage. Every value invented.

// Old DOB suffixes joined to a dotted-version prefix by underscore
// or dot block in the read-only model field and redact in ordinary
// text; the recent-year forms are dated model IDs and pass.
func TestRound6UnderscoreDotModelDateModelAndText(t *testing.T) {
	for _, model := range []string{"gpt-4.1_1984_07_19", "gpt-4.1.1984.07.19"} {
		out, res, _ := walkPayload(t, map[string]any{
			"model": model, "messages": []any{}})
		if len(res.BlockFindings) == 0 {
			t.Errorf("old underscore/dot dated model %q passed: %s", model, out)
		}
		out, res, _ = walkPayload(t, map[string]any{
			"model": "x",
			"messages": []any{map[string]any{
				"role": "user", "content": "use " + model + " please"}}})
		if strings.Contains(string(out), "1984") ||
			(len(res.BlockFindings) == 0 && res.RedactedCount == 0) {
			t.Errorf("old underscore/dot dated token in text %q leaked: %s", model, out)
		}
	}
	for _, model := range []string{"gpt-4.1_2025_04_14", "gpt-4.1.2025.04.14"} {
		out, res, _ := walkPayload(t, map[string]any{
			"model": model, "messages": []any{}})
		if len(res.BlockFindings) != 0 || res.RedactedCount != 0 ||
			!strings.Contains(string(out), model) {
			t.Errorf("recent underscore/dot dated model %q blocked/mangled: %v %d %s",
				model, res.BlockFindings, res.RedactedCount, out)
		}
	}
}

// Person and custom-entity slugs joined by quote separators block
// in protocol vocabulary fields.
func TestRound6SlugQuoteSeparatorsVocab(t *testing.T) {
	for _, sep := range []string{"`", "'", "\""} {
		for _, model := range []string{
			"jane" + sep + "public", "marcus" + sep + "webb",
		} {
			_, res, _ := walkPayload(t, map[string]any{
				"model": model, "messages": []any{}})
			if len(res.BlockFindings) == 0 {
				t.Errorf("quote-separator person slug model %q passed", model)
			}
		}
		_, res := walkPayloadEntity(t, map[string]any{
			"model": "zorblax" + sep + "holdings", "messages": []any{}})
		if len(res.BlockFindings) == 0 {
			t.Errorf("quote-separator custom entity model %q passed",
				"zorblax"+sep+"holdings")
		}
	}
}

// Placeholder code and bare DMY dates in ordinary text: the code
// call forwards clean, the dates redact.
func TestRound6FooBarBazAndBareDMYText(t *testing.T) {
	out, res, _ := walkPayload(t, map[string]any{
		"model": "x",
		"messages": []any{map[string]any{
			"role": "user", "content": "call foo(bar,baz) now"}}})
	if len(res.BlockFindings) != 0 || res.RedactedCount != 0 ||
		!strings.Contains(string(out), "foo(bar,baz)") {
		t.Errorf("placeholder code blocked/mangled: %v %d %s",
			res.BlockFindings, res.RedactedCount, out)
	}
	for _, date := range []string{"19.7.84", "19.7.1984"} {
		out, res, _ = walkPayload(t, map[string]any{
			"model": "x",
			"messages": []any{map[string]any{
				"role": "user", "content": "born " + date + " in Ohio"}}})
		if strings.Contains(string(out), date) ||
			(len(res.BlockFindings) == 0 && res.RedactedCount == 0) {
			t.Errorf("bare DMY date %q leaked in text: %s", date, out)
		}
		// Bare, with no label context at all.
		out, res, _ = walkPayload(t, map[string]any{
			"model": "x",
			"messages": []any{map[string]any{
				"role": "user", "content": date}}})
		if strings.Contains(string(out), date) ||
			(len(res.BlockFindings) == 0 && res.RedactedCount == 0) {
			t.Errorf("bare DMY date %q leaked bare in text: %s", date, out)
		}
	}
}
