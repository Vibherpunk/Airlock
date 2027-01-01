package schema

import (
	"strings"
	"testing"
)

// Synthetic-only held-out round-2 walker coverage. Every value invented.

const (
	heldJWTShort = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.abc123"
	heldJWTNone  = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJzeW50aGV0aWMifQ."
	heldJWTEmpty = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.signaturepart123"
)

func TestHeldoutDatedModelIDsPassBareDOBBlocks(t *testing.T) {
	for _, model := range []string{
		"claude-3-5-sonnet-20241022",
		"claude-sonnet-4-20250514",
		"gpt-4o-2024-08-06",
		"openai/gpt-4o-2024-08-06",
		"anthropic.claude-3-5-sonnet-20241022-v1:0",
		"claude-3-opus-20240229",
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
	// Bare date as model, and name+date model, still fail closed.
	for _, model := range []string{"2024-08-06", "20241022", "jane-public-1984-07-19", "dob-1984-07-19"} {
		out, res, _ := walkPayload(t, map[string]any{"model": model, "messages": []any{}})
		if len(res.BlockFindings) == 0 {
			t.Errorf("model %q should block, out=%s", model, out)
		}
	}
	// DOB in ordinary text is still masked, dated model mention or not.
	out, res, _ := walkPayload(t, map[string]any{
		"model":    "x",
		"messages": []any{map[string]any{"role": "user", "content": "born 1984-07-19 in Ohio"}},
	})
	if strings.Contains(string(out), "1984-07-19") || (len(res.BlockFindings) == 0 && res.RedactedCount == 0) {
		t.Errorf("text DOB forwarded raw: %s", out)
	}
}

func TestHeldoutShortJWTPolicy(t *testing.T) {
	for _, tok := range []string{heldJWTShort, heldJWTNone, heldJWTEmpty} {
		// Text: redact, never raw.
		out, res, _ := walkPayload(t, map[string]any{
			"model":    "x",
			"messages": []any{map[string]any{"role": "user", "content": "history " + tok + " end"}},
		})
		if strings.Contains(string(out), tok) {
			t.Errorf("short JWT in text forwarded raw: %s", out)
		}
		if len(res.BlockFindings) == 0 && res.RedactedCount == 0 {
			t.Errorf("short JWT in text neither blocked nor redacted: %s", out)
		}
		// Read-only model: block.
		out, res, _ = walkPayload(t, map[string]any{"model": tok, "messages": []any{}})
		if len(res.BlockFindings) == 0 {
			t.Errorf("short JWT in model should block: %s", out)
		}
		// Typed opaque: drop, not block, never raw.
		for _, payload := range []any{
			map[string]any{"model": "x", "input": []any{map[string]any{"type": "reasoning", "encrypted_content": tok}}},
			map[string]any{"model": "x", "messages": []any{map[string]any{"role": "assistant",
				"content": []any{map[string]any{"type": "thinking", "thinking": "plan", "signature": tok}}}}},
		} {
			out, res, _ = walkPayload(t, payload)
			if strings.Contains(string(out), tok) {
				t.Errorf("typed opaque short JWT forwarded raw: %s", out)
			}
			if len(res.BlockFindings) != 0 {
				t.Errorf("typed opaque short JWT should drop not block: %v", res.BlockFindings)
			}
		}
	}
}

func TestHeldoutProtocolFieldPolicyConsistent(t *testing.T) {
	values := map[string]string{
		"name": "Jane Public",
		"ssn":  "412-34-5678",
		"jwt":  heldJWTShort,
	}
	placements := map[string]func(v string) any{
		"reasoning_encrypted": func(v string) any {
			return map[string]any{"model": "x", "input": []any{map[string]any{"type": "reasoning", "encrypted_content": v}}}
		},
		"metadata_model": func(v string) any {
			return map[string]any{"model": "x", "metadata": map[string]any{"model": v}}
		},
		"metadata_role": func(v string) any {
			return map[string]any{"model": "x", "metadata": map[string]any{"role": v}}
		},
		"metadata_name": func(v string) any {
			return map[string]any{"model": "x", "metadata": map[string]any{"name": v}}
		},
		"input_role": func(v string) any {
			return map[string]any{"model": "x", "input": []any{map[string]any{"type": "message", "role": v, "content": "hi"}}}
		},
		"input_function_name": func(v string) any {
			return map[string]any{"model": "x", "input": []any{map[string]any{"type": "function_call", "name": v, "arguments": "{}"}}}
		},
		"input_model": func(v string) any {
			return map[string]any{"model": "x", "input": []any{map[string]any{"model": v}}}
		},
		"arguments_model": func(v string) any {
			return map[string]any{"model": "x", "messages": []any{map[string]any{"role": "assistant",
				"tool_calls": []any{map[string]any{"function": map[string]any{
					"name": "lookup", "arguments": `{"model":"` + v + `"}`}}}}}}
		},
		"arguments_role": func(v string) any {
			return map[string]any{"model": "x", "messages": []any{map[string]any{"role": "assistant",
				"tool_calls": []any{map[string]any{"function": map[string]any{
					"name": "lookup", "arguments": `{"role":"` + v + `"}`}}}}}}
		},
		"functions_name": func(v string) any {
			return map[string]any{"model": "x", "functions": []any{map[string]any{"name": v, "description": "d"}}}
		},
		"tool_choice_name": func(v string) any {
			return map[string]any{"model": "x", "tool_choice": map[string]any{"type": "function", "function": map[string]any{"name": v}}}
		},
		"tool_choice_string": func(v string) any {
			return map[string]any{"model": "x", "tool_choice": v}
		},
		"author_string": func(v string) any {
			return map[string]any{"model": "x", "author": v}
		},
		"author_name": func(v string) any {
			return map[string]any{"model": "x", "messages": []any{map[string]any{"author": map[string]any{"name": v}, "content": "hi"}}}
		},
		"author_role": func(v string) any {
			return map[string]any{"model": "x", "messages": []any{map[string]any{"author": map[string]any{"role": v}, "content": "hi"}}}
		},
	}
	for placeName, place := range placements {
		for valName, v := range values {
			t.Run(placeName+"/"+valName, func(t *testing.T) {
				out, res, _ := walkPayload(t, place(v))
				if strings.Contains(string(out), v) && len(res.BlockFindings) == 0 {
					t.Errorf("raw %s forwarded in %s: %s", valName, placeName, out)
				}
				// Fail-closed: block, except typed-opaque JWT drop.
				if placeName == "reasoning_encrypted" && valName == "jwt" {
					if len(res.BlockFindings) != 0 {
						t.Errorf("reasoning JWT should drop: %v", res.BlockFindings)
					}
					return
				}
				if len(res.BlockFindings) == 0 {
					t.Errorf("expected block for %s in %s, redactions=%d out=%s",
						valName, placeName, res.RedactedCount, out)
				}
			})
		}
	}
}

func TestHeldoutDataURIParamsScrubbed(t *testing.T) {
	cases := []struct{ name, uri, canary string }{
		{"name_param", "data:image/png;name=Jane Public;base64,iVBORw0KGgo=", "Jane Public"},
		{"email_param", "data:image/png;name=jane.public@acme.io;base64,iVBORw0KGgo=", "jane.public@acme.io"},
		{"percent_name", "data:application/pdf;filename=Jane%20Public.pdf;base64,JVBERi0=", "Jane%20Public"},
		{"percent_email", "data:image/jpeg;title=jane%40acme.io;base64,/9j/4AAQ", "jane%40acme.io"},
		{"audio_name", "data:audio/mpeg;name=Jane Public;base64,SUQz", "Jane Public"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, res, _ := walkPayload(t, map[string]any{
				"model": "x",
				"messages": []any{map[string]any{"role": "user", "content": []any{
					map[string]any{"type": "image_url", "image_url": map[string]any{"url": tc.uri}}}}},
			})
			if len(res.BlockFindings) == 0 && strings.Contains(string(out), tc.canary) {
				t.Errorf("data-URI param canary forwarded raw: %s", out)
			}
			if len(res.BlockFindings) == 0 && res.RedactedCount == 0 {
				t.Errorf("data-URI param neither blocked nor redacted: %s", out)
			}
		})
	}
	// Clean params pass untouched.
	out, res, _ := walkPayload(t, map[string]any{
		"model": "x",
		"messages": []any{map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "image_url", "image_url": map[string]any{
				"url": "data:image/png;name=photo.png;charset=utf-8;base64,iVBORw0KGgo="}}}}},
	})
	if len(res.BlockFindings) != 0 || res.RedactedCount != 0 {
		t.Errorf("clean data URI blocked/redacted: %v %d %s", res.BlockFindings, res.RedactedCount, out)
	}
	if !strings.Contains(string(out), "name=photo.png") {
		t.Errorf("clean data URI param mangled: %s", out)
	}
	// Read-only placement blocks instead of redacting.
	_, res, _ = walkPayload(t, map[string]any{
		"model": "data:image/png;name=Jane Public;base64,iVBORw0KGgo=", "messages": []any{},
	})
	if len(res.BlockFindings) == 0 {
		t.Errorf("data-URI name param in model should block")
	}
}

func TestHeldoutAuditMimeSlugCollapsed(t *testing.T) {
	_, res, _ := walkPayload(t, map[string]any{
		"model": "x",
		"messages": []any{map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "document", "source": map[string]any{
				"type": "base64", "media_type": "application/x-marcus-webb", "data": "JVBERi0="}},
			map[string]any{"type": "image_url", "image_url": map[string]any{
				"url": "data:image/x-marcus-webb;base64,iVBORw0KGgo="}},
		}}},
	})
	joined := strings.Join(res.MultimodalKinds, ",")
	if strings.Contains(joined, "marcus") || strings.Contains(joined, "webb") {
		t.Errorf("mime slug persisted in multimodal kinds: %v", res.MultimodalKinds)
	}
	if !strings.Contains(joined, "application/other") {
		t.Errorf("expected application/other collapse, kinds=%v", res.MultimodalKinds)
	}
	if got := SanitizeMimeKind("application/pdf"); got != "application/pdf" {
		t.Errorf("legit mime mangled: %q", got)
	}
	if got := SanitizeMimeKind("image/png; name=Jane Public"); got != "image/png" {
		t.Errorf("mime params not dropped: %q", got)
	}
}
