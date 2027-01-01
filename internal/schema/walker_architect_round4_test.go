package schema

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Vibherpunk/airlock/internal/detector"
	"github.com/Vibherpunk/airlock/internal/vault"
)

// Synthetic-only architect round-4 walker coverage. Every value invented.

func b64s(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func walkOpts(t *testing.T, payload any, mutate func(*Options)) ([]byte, *WalkResult) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	eng := detector.NewEngine(nil, nil)
	st := vault.NewStore(time.Hour)
	t.Cleanup(st.Close)
	opts := cloudGatedOptions(st.Get("architect-test"))
	if mutate != nil {
		mutate(&opts)
	}
	out, res, err := InspectAndSanitize(raw, eng, opts)
	if err != nil {
		t.Fatalf("InspectAndSanitize: %v", err)
	}
	return out, res
}

func archContentPayload(content any) map[string]any {
	return map[string]any{"model": "x", "messages": []any{
		map[string]any{"role": "user", "content": content}}}
}

func TestArchitectMimeScanAndPass(t *testing.T) {
	known := []string{
		"application/vnd.github+json",
		"application/vnd.docker.distribution.manifest.v2+json",
		"application/vnd.docker.distribution.manifest.list.v2+json",
		"application/vnd.oci.image.manifest.v1+json",
		"application/vnd.oci.image.index.v1+json",
		"application/vnd.google-apps.document",
		"application/vnd.google-apps.spreadsheet",
		"application/x-parquet", "text/x-go", "text/x-python",
		"application/vnd.api+json", "image/svg+xml",
		"application/epub+zip", "multipart/form-data",
		"text/plain; charset=utf-8",
	}
	for _, mime := range known {
		out, res, _ := walkPayload(t, map[string]any{"model": "x",
			"messages": []any{map[string]any{"role": "user",
				"content_type": mime, "content": "hi"}}})
		if len(res.BlockFindings) != 0 {
			t.Errorf("known mime %q blocked: %v", mime, res.BlockFindings)
		}
		if res.UnknownVocabPassed["mime"] != 0 {
			t.Errorf("known mime %q counted unknown: %v", mime, res.UnknownVocabPassed)
		}
		if !strings.Contains(string(out), mime) {
			t.Errorf("known mime %q not forwarded: %s", mime, out)
		}
	}
	unknownClean := []string{
		"application/vnd.unknownthing+json",
		"application/vnd.unknownthing+xml",
		"application/unknownthing+zip",
		"application/x-unknownthing",
		"text/x-unknownthing",
		"application/vnd.acme.custom-format",
		"chemical/x-pdb",
	}
	for _, mime := range unknownClean {
		out, res, _ := walkPayload(t, map[string]any{"model": "x",
			"messages": []any{map[string]any{"role": "user",
				"content_type": mime, "content": "hi"}}})
		if len(res.BlockFindings) != 0 {
			t.Errorf("unknown clean mime %q blocked: %v", mime, res.BlockFindings)
		}
		if res.UnknownVocabPassed["mime"] != 1 {
			t.Errorf("unknown clean mime %q not counted: %v", mime, res.UnknownVocabPassed)
		}
		if !strings.Contains(string(out), mime) {
			t.Errorf("unknown clean mime %q not forwarded: %s", mime, out)
		}
		// Audit collapses unknown subtypes to type/other.
		if got := SanitizeMimeKind(mime); strings.Contains(got, "unknownthing") ||
			strings.Contains(got, "acme") || strings.Contains(got, "pdb") {
			t.Errorf("unknown mime %q audit kind leaked: %q", mime, got)
		}
	}
	if got := SanitizeMimeKind("application/vnd.github+json"); got != "application/vnd.github+json" {
		t.Errorf("known mime audit kind mangled: %q", got)
	}
	if got := SanitizeMimeKind("application/vnd.unknownthing+json"); got != "application/other" {
		t.Errorf("unknown mime audit kind = %q, want application/other", got)
	}
	for _, mime := range []string{
		"application/x-marcus-webb", "image/vnd.jane-public",
		"application/vnd.jane-public+json", "text/x-jane-public",
		"image/png; name=Jane Public",
		"image/png; name=jane.public@acme.io",
	} {
		_, res, _ := walkPayload(t, map[string]any{"model": "x",
			"messages": []any{map[string]any{"role": "user",
				"content_type": mime, "content": "hi"}}})
		if len(res.BlockFindings) == 0 {
			t.Errorf("mime with sensitive finding %q passed", mime)
		}
	}
}

func TestArchitectModelAndTypeScanAndPass(t *testing.T) {
	for _, model := range []string{
		"Qwen/Qwen2.5-Coder-32B-Instruct", "qwen/qwen3-coder",
		"minimax/minimax-m2", "baidu/ernie-4.5-21b-a3b",
		"deepseek/deepseek-chat-v3-0324", "meta-llama/llama-3.3-70b-instruct",
		"openai/gpt-oss-120b", "x-ai/grok-4", "mistralai/mistral-large-2411",
		"google/gemini-2.5-pro", "anthropic/claude-sonnet-4.5",
		"gpt-4.1-2025-04-14", "claude-sonnet-4-20250514",
	} {
		out, res, _ := walkPayload(t, map[string]any{
			"model": model, "messages": []any{}})
		if len(res.BlockFindings) != 0 || res.RedactedCount != 0 {
			t.Errorf("legit model %q blocked/redacted: %v %d", model, res.BlockFindings, res.RedactedCount)
		}
		if !strings.Contains(string(out), model) {
			t.Errorf("legit model %q not forwarded: %s", model, out)
		}
	}
	// Unknown clean model passes and counts.
	out, res, _ := walkPayload(t, map[string]any{
		"model": "acme/custom-model-v2", "messages": []any{}})
	if len(res.BlockFindings) != 0 || res.UnknownVocabPassed["model"] != 1 {
		t.Errorf("unknown clean model blocked/uncounted: %v %v", res.BlockFindings, res.UnknownVocabPassed)
	}
	if !strings.Contains(string(out), "acme/custom-model-v2") {
		t.Errorf("unknown clean model not forwarded: %s", out)
	}
	for _, model := range []string{
		"jane-public", "claude-jane-public-20250514", "x-marcus-webb",
		"Jane Public", "jane.public@acme.io", "412-34-5678",
		"gpt-4-2019-05-01", "dob-1984-07-19",
	} {
		_, res, _ := walkPayload(t, map[string]any{
			"model": model, "messages": []any{}})
		if len(res.BlockFindings) == 0 {
			t.Errorf("model with sensitive finding %q passed", model)
		}
	}
	// Domain types in tool input and at top level.
	for _, ty := range []string{
		"credit-card", "date-time", "phone-number", "email-address",
		"credit_card", "input_text", "function_call_output",
		"web_search_call", "text/plain", "application/json",
	} {
		for _, payload := range []any{
			map[string]any{"model": "x", "messages": []any{map[string]any{
				"role": "assistant", "content": []any{map[string]any{
					"type": "tool_use", "id": "t1", "name": "lookup",
					"input": map[string]any{"type": ty}}}}}},
			archContentPayload([]any{map[string]any{"type": ty, "text": "hi"}}),
		} {
			_, res, _ := walkPayload(t, payload)
			if len(res.BlockFindings) != 0 {
				t.Errorf("domain type %q blocked: %v", ty, res.BlockFindings)
			}
		}
	}
	_, res, _ = walkPayload(t, archContentPayload([]any{
		map[string]any{"type": "custom-thing-thing", "text": "hi"}}))
	if len(res.BlockFindings) != 0 || res.UnknownVocabPassed["type"] != 1 {
		t.Errorf("unknown clean type blocked/uncounted: %v %v", res.BlockFindings, res.UnknownVocabPassed)
	}
	for _, ty := range []string{"x-marcus-webb", "jane-public", "Jane Public"} {
		_, res, _ := walkPayload(t, archContentPayload([]any{
			map[string]any{"type": ty, "text": "hi"}}))
		if len(res.BlockFindings) == 0 {
			t.Errorf("type with sensitive finding %q passed", ty)
		}
	}
}

func TestArchitectDataURITextualDecodeRedact(t *testing.T) {
	cases := []struct{ name, uri, canary string }{
		{"text_plain", "data:text/plain,Jane Public", "Jane Public"},
		{"text_b64", "data:text/plain;base64," + b64s("Jane Public jane.public@acme.io 206-234-5678 412-34-5678"), "SmFuZSBQdWJsaWM"},
		{"svg_plain", "data:image/svg+xml,<svg><text>Jane Public</text></svg>", "Jane Public"},
		{"svg_b64", "data:image/svg+xml;base64," + b64s("<svg>Jane Public</svg>"), "SmFuZSBQdWJsaWM"},
		{"json_plain", `data:application/json,{"name":"Jane Public"}`, "Jane Public"},
		{"plus_json_b64", "data:application/vnd.api+json;base64," + b64s(`{"name":"Jane Public"}`), "SmFuZSBQdWJsaWM"},
		{"xml_plain", "data:application/xml,<x>Jane Public</x>", "Jane Public"},
		{"plus_xml_b64", "data:application/vnd.acme+xml;base64," + b64s("<x>jane.public@acme.io</x>"), "amFuZS5wdWJsaWNAYWNtZS5pbw"},
		{"csv_plain", "data:text/csv,name,email\nJane Public,jane@acme.io", "Jane Public"},
		{"csv_b64", "data:text/csv;base64," + b64s("name\nJane Public"), "SmFuZSBQdWJsaWM"},
		{"comma_email", "data:text/plain,jane.public@acme.io", "jane.public@acme.io"},
		{"comma_phone", "data:text/plain,call 206-234-5678", "206-234-5678"},
		{"comma_ssn", "data:text/plain,ssn 412-34-5678", "412-34-5678"},
		{"comma_b64_name", "data:text/plain," + b64s("Jane Public"), "SmFuZSBQdWJsaWM"},
		{"percent_name", "data:text/plain,Jane%20Public", "Jane%20Public"},
		{"unknown_text_mime", "data:text/x-unknownthing,Jane Public", "Jane Public"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, res, _ := walkPayload(t, archContentPayload([]any{
				map[string]any{"type": "image_url", "image_url": map[string]any{"url": tc.uri}}}))
			if len(res.BlockFindings) == 0 && strings.Contains(string(out), tc.canary) {
				t.Errorf("textual data-URI canary forwarded: %s", out)
			}
			if len(res.BlockFindings) == 0 && res.RedactedCount == 0 {
				t.Errorf("textual data-URI neither blocked nor redacted: %s", out)
			}
		})
	}
	// Clean textual payloads forward byte-for-byte.
	for _, uri := range []string{
		"data:text/plain,hello world",
		"data:text/plain;base64," + b64s("hello world"),
		"data:image/svg+xml,<svg><text>hello</text></svg>",
		"data:application/json,{\"ok\":true}",
	} {
		out, res, _ := walkPayload(t, archContentPayload([]any{
			map[string]any{"type": "image_url", "image_url": map[string]any{"url": uri}}}))
		if len(res.BlockFindings) != 0 || res.RedactedCount != 0 {
			t.Errorf("clean textual data URI %q blocked/redacted: %v %d", uri, res.BlockFindings, res.RedactedCount)
		}
		var decoded struct {
			Messages []struct {
				Content []struct {
					ImageURL struct {
						URL string `json:"url"`
					} `json:"image_url"`
				} `json:"content"`
			} `json:"messages"`
		}
		if err := json.Unmarshal(out, &decoded); err != nil ||
			decoded.Messages[0].Content[0].ImageURL.URL != uri {
			t.Errorf("clean textual data URI mangled: %s", out)
		}
	}
	// Malformed base64 textual payload fails closed.
	_, res, _ := walkPayload(t, archContentPayload([]any{
		map[string]any{"type": "image_url", "image_url": map[string]any{
			"url": "data:text/plain;base64,!!!not-base64!!!"}}}))
	if len(res.BlockFindings) == 0 {
		t.Errorf("malformed textual base64 passed")
	}
}

func TestArchitectDataURIBinaryBlockDivert(t *testing.T) {
	blocked := []string{
		"data:image/png,Jane Public",
		"data:image/png;base64," + b64s("Jane Public"),
		"data:image/png;base64," + b64s("\x89PNG\r\n\x1a\nJane Public jane@acme.io"),
		"data:application/pdf;base64," + b64s("%PDF Jane Public 412-34-5678"),
		"data:application/octet-stream;base64," + b64s("hello Jane Public"),
		"data:image/png;base64," + b64s("\x89PNG"+b64s("Jane Public")),
		"data:image/jpeg;base64," + b64s("\xff\xd8\xff\xe0call 206-234-5678"),
		"data:audio/mpeg;base64," + b64s("ID3 Jane Public"),
	}
	for _, uri := range blocked {
		_, res, _ := walkPayload(t, archContentPayload([]any{
			map[string]any{"type": "image_url", "image_url": map[string]any{"url": uri}}}))
		if len(res.BlockFindings) == 0 {
			t.Errorf("binary data-URI PII passed: %q", uri)
		}
		// Auto-divert policy: divert instead of block.
		_, res = walkOpts(t, archContentPayload([]any{
			map[string]any{"type": "image_url", "image_url": map[string]any{"url": uri}}}),
			func(o *Options) { o.DivertMultimodal = true })
		if len(res.BlockFindings) != 0 || len(res.DivertCategories) == 0 {
			t.Errorf("binary data-URI PII should divert: block=%v divert=%v",
				res.BlockFindings, res.DivertCategories)
		}
	}
	for _, uri := range []string{
		"data:image/png;base64,iVBORw0KGgo=",
		"data:image/png;name=photo.png;charset=utf-8;base64,iVBORw0KGgo=",
		"data:application/pdf;base64,JVBERi0=",
	} {
		out, res, _ := walkPayload(t, archContentPayload([]any{
			map[string]any{"type": "image_url", "image_url": map[string]any{"url": uri}}}))
		if len(res.BlockFindings) != 0 || res.RedactedCount != 0 {
			t.Errorf("clean binary data URI blocked/redacted: %v %d", res.BlockFindings, res.RedactedCount)
		}
		if !strings.Contains(string(out), uri) {
			t.Errorf("clean binary data URI mangled: %s", out)
		}
	}
}

func TestArchitectInlineAndSourcePayloads(t *testing.T) {
	// Textual inline/source: decode, redact, re-encode.
	textual := map[string]any{
		"inline_text": map[string]any{"model": "x", "contents": []any{map[string]any{"parts": []any{
			map[string]any{"inlineData": map[string]any{"mimeType": "text/plain", "data": b64s("Jane Public")}}}}}},
		"inline_svg": map[string]any{"model": "x", "contents": []any{map[string]any{"parts": []any{
			map[string]any{"inlineData": map[string]any{"mimeType": "image/svg+xml", "data": b64s("<svg>Jane Public</svg>")}}}}}},
		"inline_json": map[string]any{"model": "x", "contents": []any{map[string]any{"parts": []any{
			map[string]any{"inlineData": map[string]any{"mimeType": "application/vnd.api+json", "data": b64s(`{"name":"Jane Public"}`)}}}}}},
		"inline_csv": map[string]any{"model": "x", "contents": []any{map[string]any{"parts": []any{
			map[string]any{"inlineData": map[string]any{"mimeType": "text/csv", "data": b64s("name\nJane Public")}}}}}},
		"source_text_b64": archContentPayload([]any{map[string]any{"type": "document",
			"source": map[string]any{"type": "base64", "media_type": "text/plain", "data": b64s("Jane Public")}}}),
		"source_text_plain": archContentPayload([]any{map[string]any{"type": "document",
			"source": map[string]any{"type": "text", "media_type": "text/plain", "data": "Jane Public"}}}),
	}
	for name, payload := range textual {
		t.Run(name, func(t *testing.T) {
			out, res, _ := walkPayload(t, payload)
			if strings.Contains(string(out), "Jane Public") ||
				strings.Contains(string(out), b64s("Jane Public")) {
				t.Errorf("textual payload canary forwarded: %s", out)
			}
			if len(res.BlockFindings) == 0 && res.RedactedCount == 0 {
				t.Errorf("textual payload neither blocked nor redacted: %s", out)
			}
		})
	}
	// Binary inline/source: block (or divert under auto policy).
	binary := map[string]any{
		"inline_png": map[string]any{"model": "x", "contents": []any{map[string]any{"parts": []any{
			map[string]any{"inlineData": map[string]any{"mimeType": "image/png",
				"data": b64s("\x89PNG Jane Public")}}}}}},
		"source_pdf": archContentPayload([]any{map[string]any{"type": "document",
			"source": map[string]any{"type": "base64", "media_type": "application/pdf",
				"data": b64s("%PDF Jane Public 412-34-5678")}}}),
		"inline_unknown_binary": map[string]any{"model": "x", "contents": []any{map[string]any{"parts": []any{
			map[string]any{"inlineData": map[string]any{"mimeType": "application/x-unknownthing",
				"data": b64s("hello jane.public@acme.io")}}}}}},
	}
	for name, payload := range binary {
		t.Run(name, func(t *testing.T) {
			_, res, _ := walkPayload(t, payload)
			if len(res.BlockFindings) == 0 {
				t.Errorf("binary payload PII passed")
			}
			_, res = walkOpts(t, payload, func(o *Options) { o.DivertMultimodal = true })
			if len(res.BlockFindings) != 0 || len(res.DivertCategories) == 0 {
				t.Errorf("binary payload PII should divert: block=%v divert=%v",
					res.BlockFindings, res.DivertCategories)
			}
		})
	}
	// Clean inline binary passes untouched; unknown clean mime counts.
	out, res, _ := walkPayload(t, map[string]any{"model": "x", "contents": []any{
		map[string]any{"parts": []any{map[string]any{"inlineData": map[string]any{
			"mimeType": "application/x-unknownthing", "data": b64s("\x00\x01\x02\x03")}}}}}})
	if len(res.BlockFindings) != 0 || res.UnknownVocabPassed["mime"] != 1 {
		t.Errorf("clean unknown inline blocked/uncounted: %v %v", res.BlockFindings, res.UnknownVocabPassed)
	}
	if !strings.Contains(string(out), "application/x-unknownthing") {
		t.Errorf("clean unknown inline mime not forwarded: %s", out)
	}
}

func TestArchitectStructuredHashKeysAndPlace(t *testing.T) {
	for _, key := range []string{"commit", "image", "build", "etag", "md5", "snapshot", "container"} {
		out, res, _ := walkPayload(t, archContentPayload([]any{map[string]any{
			"type": "tool_use", "id": "t1", "name": "lookup",
			"input": map[string]any{key: "abc123def456"}}}))
		if len(res.BlockFindings) != 0 || res.RedactedCount != 0 {
			t.Errorf("hash key %q blocked/redacted: %v %d %s", key, res.BlockFindings, res.RedactedCount, out)
		}
	}
	out, res, _ := walkPayload(t, archContentPayload("meeting in Paris, France tomorrow"))
	if len(res.BlockFindings) != 0 || res.RedactedCount != 0 ||
		!strings.Contains(string(out), "Paris, France") {
		t.Errorf("Paris, France FP: %v %d %s", res.BlockFindings, res.RedactedCount, out)
	}
}

func TestArchitectEmbeddedDataURI(t *testing.T) {
	// Binary PII embedded in prose blocks; textual redacts in place.
	_, res, _ := walkPayload(t, archContentPayload(
		"see data:image/png;base64,"+b64s("\x89PNG Jane Public")+" end"))
	if len(res.BlockFindings) == 0 {
		t.Errorf("embedded binary data-URI PII passed")
	}
	out, res, _ := walkPayload(t, archContentPayload(
		"see data:text/plain;base64,"+b64s("Jane Public")+" end"))
	if strings.Contains(string(out), b64s("Jane Public")) ||
		(len(res.BlockFindings) == 0 && res.RedactedCount == 0) {
		t.Errorf("embedded textual data-URI PII forwarded: %s", out)
	}
	out, res, _ = walkPayload(t, archContentPayload(
		"see data:image/png;base64,iVBORw0KGgo= end"))
	if len(res.BlockFindings) != 0 || res.RedactedCount != 0 ||
		!strings.Contains(string(out), "data:image/png;base64,iVBORw0KGgo=") {
		t.Errorf("embedded clean data URI mangled: %v %d %s", res.BlockFindings, res.RedactedCount, out)
	}
}
