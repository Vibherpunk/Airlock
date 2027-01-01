package schema

import (
	"strings"
	"testing"
)

// Synthetic-only round-3 walker coverage. Every value invented.

func TestRound3MimeTypeAllowlistBlocksSlug(t *testing.T) {
	blocked := map[string]any{
		"media_type_slug": map[string]any{"model": "x", "messages": []any{map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "document", "source": map[string]any{"type": "base64", "media_type": "application/x-marcus-webb", "data": "JVBERi0="}}}}}},
		"mimeType_vnd_slug": map[string]any{"model": "x", "contents": []any{map[string]any{"parts": []any{
			map[string]any{"inlineData": map[string]any{"mimeType": "image/vnd.jane-public", "data": "iVBORw0KGgo="}}}}}},
		"mime_type_slug": map[string]any{"model": "x", "contents": []any{map[string]any{"parts": []any{
			map[string]any{"file_data": map[string]any{"mime_type": "application/x-marcus-webb", "file_uri": "gs://x/y"}}}}}},
		"content_type_slug": map[string]any{"model": "x", "messages": []any{map[string]any{"role": "user",
			"content_type": "x-marcus-webb", "content": "hi"}}},
		"contentType_mime_slug": map[string]any{"model": "x", "messages": []any{map[string]any{"role": "user",
			"contentType": "application/x-marcus-webb", "content": "hi"}}},
		"type_slug": map[string]any{"model": "x", "messages": []any{map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "x-marcus-webb", "text": "hi"}}}}},
		"datauri_mime_slug": map[string]any{"model": "x", "messages": []any{map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "image_url", "image_url": map[string]any{"url": "data:image/x-marcus-webb;base64,iVBORw0KGgo="}}}}}},
		"datauri_app_slug": map[string]any{"model": "x", "messages": []any{map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "image_url", "image_url": map[string]any{"url": "data:application/x-marcus-webb;base64,JVBERi0="}}}}}},
		"model_kebab_name": map[string]any{"model": "claude-jane-public-20250514", "messages": []any{}},
		"mime_param_name": map[string]any{"model": "x", "messages": []any{map[string]any{"role": "user",
			"content_type": "image/png; name=Jane Public", "content": "hi"}}},
	}
	for name, p := range blocked {
		t.Run(name, func(t *testing.T) {
			out, res, _ := walkPayload(t, p)
			if len(res.BlockFindings) == 0 {
				t.Errorf("expected block, out=%s", out)
			}
			if strings.Contains(string(out), "marcus") || strings.Contains(string(out), "jane-public") {
				t.Errorf("slug forwarded: %s", out)
			}
		})
	}
	clean := map[string]any{
		"media_type_pdf": map[string]any{"model": "x", "messages": []any{map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "document", "source": map[string]any{"type": "base64", "media_type": "application/pdf", "data": "JVBERi0="}}}}}},
		"mimeType_png": map[string]any{"model": "x", "contents": []any{map[string]any{"parts": []any{
			map[string]any{"inlineData": map[string]any{"mimeType": "image/png", "data": "iVBORw0KGgo="}}}}}},
		"mimeType_text": map[string]any{"model": "x", "contents": []any{map[string]any{"parts": []any{
			map[string]any{"inlineData": map[string]any{"mimeType": "text/plain", "data": "aGk="}}}}}},
		"content_type_charset": map[string]any{"model": "x", "messages": []any{map[string]any{"role": "user",
			"content_type": "text/plain; charset=utf-8", "content": "hi"}}},
		"content_type_ndjson": map[string]any{"model": "x", "messages": []any{map[string]any{"role": "user",
			"content_type": "application/x-ndjson", "content": "hi"}}},
		"type_text": map[string]any{"model": "x", "messages": []any{map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "text", "text": "hi"}}}}},
		"type_domain": map[string]any{"model": "x", "messages": []any{map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "tool_use", "id": "toolu_1", "name": "lookup",
				"input": map[string]any{"type": "invoice", "id": "inv_1"}}}}}},
		"datauri_png": map[string]any{"model": "x", "messages": []any{map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "image_url", "image_url": map[string]any{"url": "data:image/png;base64,iVBORw0KGgo="}}}}}},
	}
	for name, p := range clean {
		t.Run("clean_"+name, func(t *testing.T) {
			out, res, _ := walkPayload(t, p)
			if len(res.BlockFindings) != 0 {
				t.Errorf("clean payload blocked: %v out=%s", res.BlockFindings, out)
			}
		})
	}
}

func TestRound3DatedModelsPassKebabNameBlocks(t *testing.T) {
	for _, model := range []string{
		"gpt-4.1-2025-04-14", "o3-2025-04-16", "o4-mini-2025-04-16",
		"claude-sonnet-4-20250514", "gpt-4o-2024-08-06",
	} {
		out, res, _ := walkPayload(t, map[string]any{
			"model":    model,
			"messages": []any{map[string]any{"role": "user", "content": "hello world"}},
		})
		if len(res.BlockFindings) != 0 || res.RedactedCount != 0 {
			t.Errorf("dated model %q blocked/redacted: %v %d %s", model, res.BlockFindings, res.RedactedCount, out)
		}
		if !strings.Contains(string(out), model) {
			t.Errorf("dated model %q not forwarded: %s", model, out)
		}
	}
	for _, model := range []string{
		"claude-jane-public-20250514", "jane-public-2025-04-14",
		"x-marcus-webb", "dob-1984-07-19",
	} {
		out, res, _ := walkPayload(t, map[string]any{"model": model, "messages": []any{}})
		if len(res.BlockFindings) == 0 {
			t.Errorf("model %q should block, out=%s", model, out)
		}
	}
}

func TestRound3DataURIAndTextAnalogues(t *testing.T) {
	cases := []struct{ name, content, canary string }{
		{"datauri_plus", "data:image/png;name=jane+public;base64,iVBORw0KGgo=", "jane+public"},
		{"datauri_doublepct", "data:image/png;name=Jane%2520Public;base64,iVBORw0KGgo=", "Jane%2520Public"},
		{"text_doublepct", "name Jane%2520Public end", "Jane%2520Public"},
		{"text_comma", "Public, Jane attended", "Public, Jane"},
		{"text_phone_dot_groups", "call 2 0 6 . 2 3 4 . 5 6 7 8 now", "2 0 6 . 2 3 4 . 5 6 7 8"},
		{"text_phone_paren_spaced", "call ( 2 0 6 ) 234-5678 now", "( 2 0 6 ) 234-5678"},
		{"text_phone_underscore", "call 206_234_5678 now", "206_234_5678"},
		{"text_word_email_tech", "reach jane at acme dot technology today", "jane at acme dot technology"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, res, _ := walkPayload(t, map[string]any{
				"model":    "x",
				"messages": []any{map[string]any{"role": "user", "content": tc.content}},
			})
			if len(res.BlockFindings) == 0 && strings.Contains(string(out), tc.canary) {
				t.Errorf("canary forwarded raw: %s", out)
			}
			if len(res.BlockFindings) == 0 && res.RedactedCount == 0 {
				t.Errorf("neither blocked nor redacted: %s", out)
			}
		})
	}
	// FP text passes untouched.
	for _, content := range []string{
		"download archive.tar.gz now",
		"SELECT * FROM t ORDER BY x DESC LIMIT 10",
		"commit abc123def456 and commit deadbeefcafe",
	} {
		out, res, _ := walkPayload(t, map[string]any{
			"model":    "x",
			"messages": []any{map[string]any{"role": "user", "content": content}},
		})
		if len(res.BlockFindings) != 0 || res.RedactedCount != 0 {
			t.Errorf("FP text %q blocked/redacted: %v %d %s", content, res.BlockFindings, res.RedactedCount, out)
		}
		if !strings.Contains(string(out), content) {
			t.Errorf("FP text %q mangled: %s", content, out)
		}
	}
}
