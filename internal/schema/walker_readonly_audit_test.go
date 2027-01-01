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

// Synthetic-only tests for final-review H1/H2 (raw forward in read-only
// protocol fields) and H5 (client-controlled audit context keys).
// Policy: JWT reversibly redacts in ordinary text; in read-only protocol
// fields redact-category/JWT content fails closed (block), except id-like
// fields where deterministic vault tokens preserve correlation, and typed
// thinking/reasoning opaque fields where JWTs are dropped.

const syntheticJWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.signaturepart1234567890"

func walkPayload(t *testing.T, payload any) ([]byte, *WalkResult, *vault.Session) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	eng := detector.NewEngine(nil, nil)
	st := vault.NewStore(time.Hour)
	t.Cleanup(st.Close)
	sess := st.Get("readonly-test")
	out, res, err := InspectAndSanitize(raw, eng, cloudGatedOptions(sess))
	if err != nil {
		t.Fatalf("InspectAndSanitize: %v", err)
	}
	return out, res, sess
}

func TestReadOnlyFieldsNeverForwardRaw(t *testing.T) {
	secrets := map[string]string{
		"jwt":  syntheticJWT,
		"name": "Jane Public",
		"ssn":  "412-34-5678",
	}
	placements := map[string]func(v string) any{
		"model": func(v string) any {
			return map[string]any{"model": v, "messages": []any{}}
		},
		"role": func(v string) any {
			return map[string]any{"model": "x", "messages": []any{map[string]any{"role": v, "content": "hi"}}}
		},
		"tool_name": func(v string) any {
			return map[string]any{"model": "x", "tools": []any{map[string]any{"name": v, "description": "d"}}}
		},
		"tool_use_name": func(v string) any {
			return map[string]any{"model": "x", "messages": []any{map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "tool_use", "id": "toolu_01", "name": v}}}}}
		},
		"signature_untyped": func(v string) any {
			return map[string]any{"model": "x", "messages": []any{map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "text", "text": "hi", "signature": v}}}}}
		},
		"encrypted_content_untyped": func(v string) any {
			return map[string]any{"model": "x", "x": map[string]any{"encrypted_content": v}}
		},
		"redacted_thinking_data": func(v string) any {
			return map[string]any{"model": "x", "messages": []any{map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "redacted_thinking", "data": v}}}}}
		},
		"cache_control_type": func(v string) any {
			return map[string]any{"model": "x", "messages": []any{map[string]any{"role": "user", "content": []any{map[string]any{"type": "text", "text": "hi", "cache_control": map[string]any{"type": v}}}}}}
		},
		"type_field": func(v string) any {
			return map[string]any{"model": "x", "messages": []any{map[string]any{"role": "user", "content": []any{map[string]any{"type": v, "text": "hi"}}}}}
		},
	}
	for placeName, place := range placements {
		for secretName, v := range secrets {
			t.Run(placeName+"/"+secretName, func(t *testing.T) {
				out, res, _ := walkPayload(t, place(v))
				if len(res.BlockFindings) == 0 && strings.Contains(string(out), v) {
					t.Errorf("raw %s forwarded in %s: %s", secretName, placeName, out)
				}
				if len(res.BlockFindings) == 0 {
					t.Errorf("expected fail-closed block for %s in %s, redactions=%d out=%s",
						secretName, placeName, res.RedactedCount, out)
				}
			})
		}
	}
}

func TestJWTPolicyTextRedactsTypedOpaqueDrops(t *testing.T) {
	// Ordinary text: reversible redaction, rehydrates back.
	out, res, sess := walkPayload(t, map[string]any{
		"model": "x",
		"messages": []any{map[string]any{"role": "user",
			"content": "history token " + syntheticJWT + " end"}},
	})
	if len(res.BlockFindings) != 0 {
		t.Fatalf("JWT in text blocked: %v", res.BlockFindings)
	}
	if strings.Contains(string(out), syntheticJWT) {
		t.Fatalf("JWT in text forwarded raw: %s", out)
	}
	restored, err := RehydrateJSON(out, sess)
	if err != nil || !strings.Contains(string(restored), syntheticJWT) {
		t.Errorf("JWT redaction not reversible: %s err=%v", restored, err)
	}

	// Typed thinking signature / reasoning encrypted_content: dropped.
	for _, payload := range []any{
		map[string]any{"model": "x", "messages": []any{map[string]any{"role": "assistant",
			"content": []any{map[string]any{"type": "thinking", "thinking": "plan", "signature": syntheticJWT}}}}},
		map[string]any{"model": "x", "input": []any{map[string]any{"type": "reasoning", "encrypted_content": syntheticJWT}}},
	} {
		out, res, _ := walkPayload(t, payload)
		if strings.Contains(string(out), syntheticJWT) {
			t.Errorf("typed opaque JWT forwarded raw: %s", out)
		}
		if len(res.BlockFindings) != 0 {
			t.Errorf("typed opaque JWT should drop, not block: %v", res.BlockFindings)
		}
	}

	// Object key: redacted/renamed, never raw.
	out, res, _ = walkPayload(t, map[string]any{"model": "x", syntheticJWT: "v"})
	if strings.Contains(string(out), syntheticJWT) {
		t.Errorf("JWT as key forwarded raw: %s (blocked=%d)", out, len(res.BlockFindings))
	}
}

func TestToolIDRedactsPreservingCorrelation(t *testing.T) {
	uuid := "550e8400-e29b-41d4-a716-446655440000"
	out, res, sess := walkPayload(t, map[string]any{
		"model": "x",
		"messages": []any{
			map[string]any{"role": "assistant", "content": []any{
				map[string]any{"type": "tool_use", "id": uuid, "name": "lookup"}}},
			map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "tool_result", "tool_use_id": uuid, "content": "ok"}}},
		},
	})
	if len(res.BlockFindings) != 0 {
		t.Fatalf("UUID tool id blocked: %v", res.BlockFindings)
	}
	if strings.Contains(string(out), uuid) {
		t.Fatalf("UUID tool id forwarded raw: %s", out)
	}
	// Both occurrences map to the same token (pairing preserved).
	var decoded struct {
		Messages []struct {
			Content []struct {
				ID        string `json:"id"`
				ToolUseID string `json:"tool_use_id"`
			} `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatal(err)
	}
	id := decoded.Messages[0].Content[0].ID
	tid := decoded.Messages[1].Content[0].ToolUseID
	if id == "" || id != tid {
		t.Errorf("tool id correlation broken: id=%q tool_use_id=%q", id, tid)
	}
	restored, err := RehydrateJSON(out, sess)
	if err != nil || !strings.Contains(string(restored), uuid) {
		t.Errorf("tool id not rehydrated: %s err=%v", restored, err)
	}

	// JWT in tool-use id: redacted (id-like), never raw.
	out, res, _ = walkPayload(t, map[string]any{
		"model": "x",
		"messages": []any{map[string]any{"role": "assistant", "content": []any{
			map[string]any{"type": "tool_use", "id": syntheticJWT, "name": "lookup"}}}},
	})
	if strings.Contains(string(out), syntheticJWT) {
		t.Errorf("JWT tool id forwarded raw: %s blocked=%d", out, len(res.BlockFindings))
	}
}

// Legitimate protocol values must pass through untouched (no finding, no
// block, no redaction) — the read-only fail-closed rule depends on it.
func TestProtocolValuesPassThrough(t *testing.T) {
	payload := map[string]any{
		"model": "claude-sonnet-4-5",
		"messages": []any{
			map[string]any{"role": "system", "content": "You are helpful."},
			map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "text", "text": "hello world",
					"cache_control": map[string]any{"type": "ephemeral"}}}},
			map[string]any{"role": "assistant", "content": []any{
				map[string]any{"type": "tool_use", "id": "toolu_01AbCdEfGhIjKlMnOpQrSt", "name": "get_weather"},
				map[string]any{"type": "thinking", "thinking": "plan the refactor", "signature": "sig_cryptographic_abc123"},
			}, "finish_reason": "tool_use"},
			map[string]any{"role": "tool", "tool_call_id": "call_abc123XYZ", "content": "sunny"},
		},
		"tools": []any{
			map[string]any{"name": "search_files", "description": "Search the codebase"},
			map[string]any{"name": "read_file", "description": "Read a file"},
			map[string]any{"name": "list_directory", "description": "List entries"},
			map[string]any{"name": "run_command", "description": "Run a shell command"},
		},
		"response_format": map[string]any{"type": "json_object"},
	}
	out, res, _ := walkPayload(t, payload)
	if len(res.BlockFindings) != 0 {
		t.Fatalf("legit protocol payload blocked: %v", res.BlockFindings)
	}
	if res.RedactedCount != 0 {
		t.Fatalf("legit protocol payload redacted %d: %s", res.RedactedCount, out)
	}
	for _, want := range []string{"claude-sonnet-4-5", "get_weather", "search_files",
		"toolu_01AbCdEfGhIjKlMnOpQrSt", "ephemeral", "sig_cryptographic_abc123"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("protocol value %q missing from output %s", want, out)
		}
	}
	for _, model := range []string{"gpt-5.2-codex", "muse-spark-1.3", "qwen3-coder-30b", "gemini-3-pro-preview"} {
		_, res, _ := walkPayload(t, map[string]any{"model": model, "messages": []any{}})
		if len(res.BlockFindings) != 0 || res.RedactedCount != 0 {
			t.Errorf("model %q blocked/redacted: %v %d", model, res.BlockFindings, res.RedactedCount)
		}
	}
}

func TestBlockContextsSanitized(t *testing.T) {
	longKey := strings.Repeat("k", 2000)
	payload := map[string]any{
		"model":               "x",
		"jane.public@acme.io": "sk_" + "live_abcdefghijklmnopqrstuvwx",
		longKey:               "sk_" + "live_abcdefghijklmnopqrstuvwx",
		"Jane Public":         "sk_" + "live_abcdefghijklmnopqrstuvwx",
		"messages":            []any{map[string]any{"role": "user", "content": "sk_" + "live_abcdefghijklmnopqrstuvwx"}},
	}
	_, res, _ := walkPayload(t, payload)
	if len(res.BlockFindings) == 0 {
		t.Fatal("expected block findings")
	}
	for k := range res.BlockContexts {
		if strings.Contains(k, "jane") || strings.Contains(k, "Jane") || strings.Contains(k, "@") {
			t.Errorf("client-controlled key leaked into BlockContexts: %q", k)
		}
		if len(k) > 64 {
			t.Errorf("BlockContexts key unbounded: len=%d", len(k))
		}
	}
	// Allowlisted protocol context stays readable.
	if res.BlockContexts["content"] == 0 {
		t.Errorf("expected allowlisted content context, got %v", res.BlockContexts)
	}
	// Hashed keys carry length for correlation.
	foundHash := false
	for k := range res.BlockContexts {
		if strings.HasPrefix(k, "key_sha256_") && strings.Contains(k, "_len2000") {
			foundHash = true
		}
	}
	if !foundHash {
		t.Errorf("expected hashed long key with length, got %v", res.BlockContexts)
	}
}

func TestBlockContextsCapped(t *testing.T) {
	payload := map[string]any{"model": "x"}
	for i := 0; i < 100; i++ {
		payload["key"+strings.Repeat("x", i+1)] = "sk_" + "live_abcdefghijklmnopqrstuvwx"
	}
	_, res, _ := walkPayload(t, payload)
	if len(res.BlockContexts) > maxBlockContexts+1 {
		t.Errorf("BlockContexts not capped: %d entries", len(res.BlockContexts))
	}
}

func TestMultimodalKindSanitized(t *testing.T) {
	_, res, _ := walkPayload(t, map[string]any{
		"model": "x",
		"messages": []any{map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "image", "mimeType": "image/png; name=Jane Public jane.public@acme.io"},
			map[string]any{"type": "document", "media_type": strings.Repeat("a", 500)},
		}}},
	})
	for _, k := range res.MultimodalKinds {
		if strings.Contains(k, "Jane") || strings.Contains(k, "@") || len(k) > 80 {
			t.Errorf("multimodal kind leaked/unbounded: %q", k)
		}
	}
}

// H6 end-to-end: obfuscated values in message content are blocked or
// whole-value/span redacted with no raw or decodable suffix forwarded.
func TestObfuscatedContentNeverForwardedRaw(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	cases := []struct{ name, content, canary string }{
		{"email_bracket", "reach jane [at] acme [dot] io", "acme [dot] io"},
		{"email_paren", "reach jane(at)acme.io", "jane(at)acme.io"},
		{"b64_name", "contact " + b64("Jane Public") + " end", b64("Jane Public")},
		{"b64_email", "contact " + b64("jane.public@acme.io") + " end", b64("jane.public@acme.io")},
		{"b64_phone", "call " + b64("206-234-5678") + " end", b64("206-234-5678")},
		{"mac_hyphen", "mac aa-bb-cc-dd-ee-ff end", "aa-bb-cc-dd-ee-ff"},
		{"mac_dotted", "mac aabb.ccdd.eeff end", "aabb.ccdd.eeff"},
		{"uuid_unhyphenated", "id 550e8400e29b41d4a716446655440000 end", "550e8400e29b41d4a716446655440000"},
		{"ipv4_leading_zero", "ip 010.0.0.1 end", "010.0.0.1"},
		{"ipv4_hex_octet", "ip 0xcb.0.113.77 end", "0xcb.0.113.77"},
		{"phone_digit_spaced", "call 2 0 6 2 3 4 5 6 7 8 now", "2 3 4 5 6 7 8"},
		{"reid_nurses", "one of 12 nurses at Harwell", "one of 12 nurses"},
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
				t.Errorf("no block/redaction for %q: %s", tc.content, out)
			}
		})
	}
}

func TestReadOnlyExtraPlacements(t *testing.T) {
	b64name := base64.StdEncoding.EncodeToString([]byte("Jane Public"))
	cases := []struct {
		name    string
		payload any
		canary  string
	}{
		{"finish_reason_jwt", map[string]any{"model": "x", "choices": []any{map[string]any{"finish_reason": syntheticJWT}}}, syntheticJWT},
		{"stop_reason_name", map[string]any{"model": "x", "stop_reason": "Jane Public"}, "Jane Public"},
		{"encoding_format_ssn", map[string]any{"model": "x", "encoding_format": "412-34-5678"}, "412-34-5678"},
		{"model_array_name", map[string]any{"model": []any{"Jane Public"}}, "Jane Public"},
		{"model_b64_name", map[string]any{"model": b64name}, b64name},
		{"model_hex_name", map[string]any{"model": "4a616e65205075626c6963"}, "4a616e65205075626c6963"},
		{"model_bracket_email", map[string]any{"model": "jane [at] acme [dot] io"}, "acme [dot] io"},
		{"reasoning_encrypted_name", map[string]any{"model": "x", "input": []any{map[string]any{"type": "reasoning", "encrypted_content": "Jane Public"}}}, "Jane Public"},
		{"thinking_signature_name", map[string]any{"model": "x", "messages": []any{map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "thinking", "thinking": "plan", "signature": "Jane Public"}}}}}, "Jane Public"},
		{"function_name", map[string]any{"model": "x", "tools": []any{map[string]any{"type": "function", "function": map[string]any{"name": "Jane Public"}}}}, "Jane Public"},
		{"message_name_field", map[string]any{"model": "x", "messages": []any{map[string]any{"role": "user", "name": "Jane Public", "content": "hi"}}}, "Jane Public"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, res, _ := walkPayload(t, tc.payload)
			if len(res.BlockFindings) == 0 && strings.Contains(string(out), tc.canary) {
				t.Errorf("canary forwarded raw: %s", out)
			}
			if len(res.BlockFindings) == 0 && res.RedactedCount == 0 {
				t.Errorf("no block/redaction: %s", out)
			}
		})
	}
	// Numeric SSN under a read-only key fails closed.
	eng := detector.NewEngine(nil, nil)
	st := vault.NewStore(time.Hour)
	defer st.Close()
	out, res, err := InspectAndSanitize([]byte(`{"model":412345678,"messages":[]}`), eng, cloudGatedOptions(st.Get("num")))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.BlockFindings) == 0 && strings.Contains(string(out), "412345678") {
		t.Errorf("numeric SSN in model forwarded raw: %s", out)
	}
}
