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

func cloudGatedOptions(sess *vault.Session) Options {
	redact := map[string]bool{}
	for _, c := range config.DefaultCloudRedactCategories() {
		redact[c] = true
	}
	return Options{
		BlockSet:  map[string]bool{detector.CatSecret: true},
		RedactSet: redact,
		Session:   sess,
	}
}

var round2Canaries = []string{
	"Jane Public", "jane public", "JANE PUBLIC", "Public, Jane",
	"412-34-5678", "412.34.5678", "412345678",
	"1984-07-19", "July 19, 1984",
	"206.234.5678", "2062345678",
	"742 evergreen terrace", "PO Box 1234",
	"jane.public@acme.io",
}

// Every message content type is scrubbed: text, thinking, reasoning,
// tool_use input, tool_result, function_call arguments/output, Gemini parts.
func TestRound2AllContentTypesScrubbedAndRehydrated(t *testing.T) {
	eng := detector.NewEngine(nil, nil)
	st := vault.NewStore(time.Hour)
	defer st.Close()
	sess := st.Get("round2")

	secret := "Jane Public ssn 412-34-5678 dob 1984-07-19 phone 206.234.5678 addr 742 evergreen terrace mail jane.public@acme.io"
	payload := map[string]any{
		"model": "muse-spark-1.3-contributor",
		"messages": []any{
			map[string]any{"role": "user", "content": secret},
			map[string]any{"role": "assistant", "content": []any{
				map[string]any{"type": "thinking", "thinking": secret, "signature": "sig_abc"},
				map[string]any{"type": "text", "text": secret},
				map[string]any{"type": "tool_use", "id": "toolu_1", "name": "lookup", "input": map[string]any{"q": secret}},
			}},
			map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "tool_result", "tool_use_id": "toolu_1", "content": secret},
			}},
			map[string]any{"role": "assistant", "content": "ok", "reasoning_content": secret, "reasoning": secret,
				"tool_calls": []any{map[string]any{"id": "call_1", "type": "function",
					"function": map[string]any{"name": "lookup", "arguments": `{"q":"` + secret + `"}`}}}},
			map[string]any{"role": "tool", "tool_call_id": "call_1", "content": secret},
		},
		"input": []any{
			map[string]any{"type": "reasoning", "summary": []any{map[string]any{"type": "summary_text", "text": secret}}},
			map[string]any{"type": "function_call", "name": "lookup", "arguments": `{"q":"` + secret + `"}`, "call_id": "call_2"},
			map[string]any{"type": "function_call_output", "call_id": "call_2", "output": secret},
		},
		"contents": []any{
			map[string]any{"role": "model", "parts": []any{
				map[string]any{"text": secret, "thought": true},
				map[string]any{"functionCall": map[string]any{"name": "lookup", "args": map[string]any{"q": secret}}},
				map[string]any{"functionResponse": map[string]any{"name": "lookup", "response": map[string]any{"q": secret}}},
			}},
		},
	}
	raw, _ := json.Marshal(payload)
	out, res, err := InspectAndSanitize(raw, eng, cloudGatedOptions(sess))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.BlockFindings) != 0 {
		t.Fatalf("maskable PII must not hard-block: %+v", res.BlockFindings)
	}
	for _, canary := range round2Canaries {
		if strings.Contains(string(out), canary) {
			t.Errorf("raw canary %q forwarded upstream: %s", canary, out)
		}
	}
	if strings.Contains(string(out), "sig_abc") {
		t.Errorf("signature of mutated thinking block forwarded: %s", out)
	}
	if res.RedactedCount == 0 {
		t.Fatalf("expected redactions, got %+v", res)
	}

	// Exact rehydration: the sanitized payload restores byte-for-byte
	// (modulo the dropped signature and canonical key order).
	rehydrated, err := RehydrateJSON(out, sess)
	if err != nil {
		t.Fatal(err)
	}
	var got, want map[string]any
	if err := json.Unmarshal(rehydrated, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	// Remove the signature from want: it is intentionally dropped.
	msgs := want["messages"].([]any)
	blocks := msgs[1].(map[string]any)["content"].([]any)
	delete(blocks[0].(map[string]any), "signature")
	gotJSON, _ := json.Marshal(got)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("rehydration not exact:\ngot  %s\nwant %s", gotJSON, wantJSON)
	}
}

// Snake/camel keys containing names are renamed to tokens and restored.
func TestRound2NameKeysRenamedAndRestored(t *testing.T) {
	eng := detector.NewEngine(nil, nil)
	st := vault.NewStore(time.Hour)
	defer st.Close()
	sess := st.Get("keys")

	payload := []byte(`{"model":"x","messages":[{"role":"user","content":"hi","jane_public":{"janePublic":1,"JANE_PUBLIC_SSN":"412.34.5678","user_name":"keep"}}]}`)
	out, res, err := InspectAndSanitize(payload, eng, cloudGatedOptions(sess))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.BlockFindings) != 0 {
		t.Fatalf("name keys must mask, not block: %+v", res.BlockFindings)
	}
	for _, bad := range []string{"jane_public", "janePublic", "JANE_PUBLIC", "412.34.5678"} {
		if strings.Contains(string(out), bad) {
			t.Errorf("raw %q in sanitized output: %s", bad, out)
		}
	}
	if !strings.Contains(string(out), `"user_name":"keep"`) {
		t.Errorf("ordinary snake_case key mutated: %s", out)
	}
	rehydrated, err := RehydrateJSON(out, sess)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"jane_public", "janePublic", "JANE_PUBLIC_SSN", "412.34.5678"} {
		if !strings.Contains(string(rehydrated), want) {
			t.Errorf("rehydrated output missing %q: %s", want, rehydrated)
		}
	}
}

// Unmutated thinking keeps its signature; secrets in thinking still block.
func TestRound2ThinkingSignatureKeptWhenCleanSecretBlocks(t *testing.T) {
	eng := detector.NewEngine(nil, nil)
	st := vault.NewStore(time.Hour)
	defer st.Close()
	sess := st.Get("sig")

	clean := []byte(`{"model":"x","messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"plan the refactor","signature":"sig_keep"}]}]}`)
	out, res, err := InspectAndSanitize(clean, eng, cloudGatedOptions(sess))
	if err != nil || len(res.BlockFindings) != 0 {
		t.Fatalf("clean thinking blocked: err=%v res=%+v", err, res)
	}
	if !strings.Contains(string(out), "sig_keep") {
		t.Fatalf("clean thinking signature dropped: %s", out)
	}

	secret := []byte(`{"model":"x","messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"key sk_live_` + "99a8b7c6d5e4f3a2b1c0d9e8f7" + `","signature":"sig_x"}]}]}`)
	_, res, err = InspectAndSanitize(secret, eng, cloudGatedOptions(sess))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.BlockFindings) == 0 {
		t.Fatalf("secret in thinking must hard-block")
	}
}
