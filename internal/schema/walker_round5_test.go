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

// Synthetic-only round-5 walker coverage. Every value invented.

func walkPayloadEntity(t *testing.T, payload any) ([]byte, *WalkResult) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	eng := detector.NewEngine([]config.CustomEntity{
		{Value: "Zorblax Holdings", Category: "entity", Action: "redact"},
	}, nil)
	st := vault.NewStore(time.Hour)
	t.Cleanup(st.Close)
	out, res, err := InspectAndSanitize(raw, eng, cloudGatedOptions(st.Get("round5-test")))
	if err != nil {
		t.Fatalf("InspectAndSanitize: %v", err)
	}
	return out, res
}

func TestRound5MimeSegmentBoundarySlug(t *testing.T) {
	for _, mime := range []string{
		"application/x-jane;public", "application/x-jane; public",
		"application/jane;public", "text/jane;public",
		"application/vnd.jane;public",
	} {
		_, res, _ := walkPayload(t, map[string]any{"model": "x",
			"messages": []any{map[string]any{"role": "user",
				"content_type": mime, "content": "hi"}}})
		if len(res.BlockFindings) == 0 {
			t.Errorf("segment-boundary mime slug %q passed", mime)
		}
	}
	_, res, _ := walkPayload(t, archContentPayload([]any{
		map[string]any{"type": "image_url", "image_url": map[string]any{
			"url": "data:application/x-jane;public;base64,iVBORw0KGgo="}}}))
	if len(res.BlockFindings) == 0 {
		t.Errorf("data-URI segment-boundary slug passed")
	}
	for _, mime := range []string{
		"text/plain; charset=utf-8",
		"multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW",
		"image/png;name=photo.png;charset=utf-8",
	} {
		out, res, _ := walkPayload(t, map[string]any{"model": "x",
			"messages": []any{map[string]any{"role": "user",
				"content_type": mime, "content": "hi"}}})
		if len(res.BlockFindings) != 0 || !strings.Contains(string(out), mime) {
			t.Errorf("clean mime params %q blocked/mangled: %v %s", mime, res.BlockFindings, out)
		}
	}
}

func TestRound5OfficeAndUnknownThingPass(t *testing.T) {
	for _, mime := range []string{
		"application/vnd.openxmlformats-officedocument.wordprocessingml.document",
		"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
		"application/vnd.openxmlformats-officedocument.presentationml.presentation",
	} {
		out, res, _ := walkPayload(t, map[string]any{"model": "x",
			"messages": []any{map[string]any{"role": "user",
				"content_type": mime, "content": "hi"}}})
		if len(res.BlockFindings) != 0 || res.UnknownVocabPassed["mime"] != 0 ||
			!strings.Contains(string(out), mime) {
			t.Errorf("legit Office mime %q blocked/unknown/mangled: %v %v %s",
				mime, res.BlockFindings, res.UnknownVocabPassed, out)
		}
	}
	for _, mime := range []string{
		"application/x-zorblax-thing", "application/vnd.zorblax-thing",
	} {
		out, res := walkPayloadEntity(t, map[string]any{"model": "x",
			"messages": []any{map[string]any{"role": "user",
				"content_type": mime, "content": "hi"}}})
		if len(res.BlockFindings) != 0 || res.UnknownVocabPassed["mime"] != 1 ||
			!strings.Contains(string(out), mime) {
			t.Errorf("unknown zorblax-thing mime %q blocked/uncounted: %v %v %s",
				mime, res.BlockFindings, res.UnknownVocabPassed, out)
		}
	}
	for _, payload := range []any{
		map[string]any{"model": "zorblax-thing", "messages": []any{}},
		archContentPayload([]any{map[string]any{"type": "zorblax-thing", "text": "hi"}}),
	} {
		_, res := walkPayloadEntity(t, payload)
		if len(res.BlockFindings) != 0 {
			t.Errorf("zorblax-thing vocab blocked: %v", res.BlockFindings)
		}
	}
}

func TestRound5CustomEntitySlugVocabBlocks(t *testing.T) {
	payloads := map[string]any{
		"model": map[string]any{"model": "zorblax-holdings", "messages": []any{}},
		"type":  archContentPayload([]any{map[string]any{"type": "zorblax-holdings", "text": "hi"}}),
		"mime": map[string]any{"model": "x", "messages": []any{
			map[string]any{"role": "user", "content_type": "application/x-zorblax-holdings", "content": "hi"}}},
		"mime_vnd": map[string]any{"model": "x", "messages": []any{
			map[string]any{"role": "user", "content_type": "application/vnd.zorblax-holdings", "content": "hi"}}},
	}
	for name, payload := range payloads {
		_, res := walkPayloadEntity(t, payload)
		if len(res.BlockFindings) == 0 {
			t.Errorf("custom entity slug in %s passed", name)
		}
	}
}

func TestRound5InlineDataPlainTextRawScan(t *testing.T) {
	inline := func(mime, data string) map[string]any {
		return map[string]any{"model": "x", "contents": []any{
			map[string]any{"parts": []any{map[string]any{
				"inlineData": map[string]any{"mimeType": mime, "data": data}}}}}}
	}
	for _, tc := range []struct{ name, mime, data, canary string }{
		{"plain_name", "text/plain", "Jane Public", "Jane Public"},
		{"plain_email", "text/plain", "jane.public@acme.io", "jane.public@acme.io"},
		{"plain_ssn", "text/plain", "412-34-5678", "412-34-5678"},
		{"plain_name_png", "image/png", "Jane Public", "Jane Public"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, res, _ := walkPayload(t, inline(tc.mime, tc.data))
			if len(res.BlockFindings) == 0 && strings.Contains(string(out), tc.canary) {
				t.Errorf("plain inlineData canary forwarded: %s", out)
			}
			if len(res.BlockFindings) == 0 && res.RedactedCount == 0 {
				t.Errorf("plain inlineData neither blocked nor redacted: %s", out)
			}
		})
	}
	for _, data := range []string{"hello world", b64s("hello world")} {
		out, res, _ := walkPayload(t, inline("text/plain", data))
		if len(res.BlockFindings) != 0 || res.RedactedCount != 0 ||
			!strings.Contains(string(out), data) {
			t.Errorf("clean inlineData %q blocked/redacted/mangled: %v %d %s",
				data, res.BlockFindings, res.RedactedCount, out)
		}
	}
	_, res, _ := walkPayload(t, archContentPayload([]any{
		map[string]any{"type": "image_url", "image_url": map[string]any{
			"url": "data:text/plain;base64,Jane Public"}}}))
	if len(res.BlockFindings) == 0 {
		t.Errorf("data-URI base64 plain name passed")
	}
}

func TestRound5ModelDateLabelsBlock(t *testing.T) {
	for _, model := range []string{
		"user-1-2025-04-14", "account-1-2025-04-14",
		"customer1-2025-04-14", "patient1-2025-04-14", "dob1-2025-04-14",
	} {
		_, res, _ := walkPayload(t, map[string]any{
			"model": model, "messages": []any{}})
		if len(res.BlockFindings) == 0 {
			t.Errorf("labelled dated model %q passed", model)
		}
	}
	out, res, _ := walkPayload(t, map[string]any{
		"model": "gpt-4.1-2025-04-14", "messages": []any{}})
	if len(res.BlockFindings) != 0 || !strings.Contains(string(out), "gpt-4.1-2025-04-14") {
		t.Errorf("legit dated model blocked: %v %s", res.BlockFindings, out)
	}
}

// Class-5: a dotted-version model prefix must not carry an old DOB
// raw in the model field or in message text, and punctuation slug
// separators block in vocabulary fields.
func TestClass5DottedVersionDOBModelAndText(t *testing.T) {
	for _, model := range []string{
		"gpt-4.1-1984-07-19", "claude-3.5-1984-07-19",
		"llama-3.3-1984-07-19", "ernie-4.5-1984-07-19",
		"qwen2.5-1984-07-19",
	} {
		out, res, _ := walkPayload(t, map[string]any{
			"model": model, "messages": []any{}})
		if len(res.BlockFindings) == 0 {
			t.Errorf("dotted-version DOB model %q passed: %s", model, out)
		}
	}
	out, res, _ := walkPayload(t, map[string]any{
		"model": "gpt-4.1-2025-04-14", "messages": []any{}})
	if len(res.BlockFindings) != 0 || !strings.Contains(string(out), "gpt-4.1-2025-04-14") {
		t.Errorf("legit dated model blocked: %v %s", res.BlockFindings, out)
	}
	// Ordinary text: the DOB inside the dotted-version token is
	// redacted or blocked, never forwarded raw.
	out, res, _ = walkPayload(t, map[string]any{
		"model": "x",
		"messages": []any{map[string]any{"role": "user",
			"content": "model gpt-4.1-1984-07-19 end"}}})
	if strings.Contains(string(out), "1984-07-19") {
		t.Errorf("text dotted-version DOB forwarded raw: %s", out)
	}
	if len(res.BlockFindings) == 0 && res.RedactedCount == 0 {
		t.Errorf("text dotted-version DOB neither blocked nor redacted: %s", out)
	}
	for _, text := range []string{
		"dob 1984.07.19", "born 19.07.1984", "dob 84-07-19",
		"dob 7_19_84", "dob 7 19 84", "marcus at acme dot io",
	} {
		out, res, _ = walkPayload(t, map[string]any{
			"model":    "x",
			"messages": []any{map[string]any{"role": "user", "content": text}}})
		if strings.Contains(string(out), text) {
			t.Errorf("text canary %q forwarded raw: %s", text, out)
		}
		if len(res.BlockFindings) == 0 && res.RedactedCount == 0 {
			t.Errorf("text canary %q neither blocked nor redacted: %s", text, out)
		}
	}
	for _, model := range []string{"marcus,webb", "jane(public", "marcus[webb"} {
		_, res, _ := walkPayload(t, map[string]any{
			"model": model, "messages": []any{}})
		if len(res.BlockFindings) == 0 {
			t.Errorf("punctuation slug model %q passed", model)
		}
	}
}
