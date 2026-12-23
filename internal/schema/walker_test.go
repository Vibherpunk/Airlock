package schema

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Vibherpunk/airlock/internal/config"
	"github.com/Vibherpunk/airlock/internal/detector"
	"github.com/Vibherpunk/airlock/internal/vault"
)

func TestAnthropicThinkingScrubbedSignatureDroppedAndNestedToolNameScanned(t *testing.T) {
	eng := detector.NewEngine([]config.CustomEntity{
		{Value: "Acme Holdings LLC", Category: "entity", Action: "redact"},
	}, nil)
	st := vault.NewStore(time.Hour)
	defer st.Close()
	sess := st.Get("s1")

	payload := map[string]any{
		"model": "claude-sonnet-5-5",
		"messages": []any{
			map[string]any{
				"role": "assistant",
				"content": []any{
					map[string]any{
						"type":      "thinking",
						"thinking":  "Internal note mentioning Acme Holdings LLC",
						"signature": "sig_cryptographic_abc123",
					},
					map[string]any{
						"type": "tool_use",
						"id":   "toolu_01",
						"name": "lookup_vendor",
						"input": map[string]any{
							"name":      "Acme Holdings LLC",
							"email":     "cfo@acme.io",
							"signature": "Jane Doe", // User-data "signature" key MUST NOT disable redaction!
						},
					},
				},
			},
		},
	}
	raw, _ := json.Marshal(payload)

	out, res, err := InspectAndSanitize(raw, eng, Options{
		BlockSet:  map[string]bool{detector.CatSecret: true},
		RedactSet: map[string]bool{detector.CatEntity: true, detector.CatPIIContact: true},
		Session:   sess,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.BlockFindings) != 0 {
		t.Fatalf("unexpected block findings: %+v", res.BlockFindings)
	}

	var parsed map[string]any
	_ = json.Unmarshal(out, &parsed)
	blocks := parsed["messages"].([]any)[0].(map[string]any)["content"].([]any)
	thinking := blocks[0].(map[string]any)
	if strings.Contains(thinking["thinking"].(string), "Acme Holdings LLC") {
		t.Fatalf("thinking block was forwarded raw! %+v", thinking)
	}
	if _, hasSig := thinking["signature"]; hasSig {
		t.Fatalf("mutated thinking block must drop its now-invalid signature: %+v", thinking)
	}
	toolUse := blocks[1].(map[string]any)
	if toolUse["name"] != "lookup_vendor" {
		t.Fatalf("protocol tool name mutated: %v", toolUse["name"])
	}
	toolInput := toolUse["input"].(map[string]any)
	if !strings.HasPrefix(toolInput["name"].(string), "AIRLOCK_ENT_") {
		t.Fatalf("nested tool input 'name' was NOT redacted (signature spoof?): %v", toolInput["name"])
	}
	if !strings.HasPrefix(toolInput["email"].(string), "AIRLOCK_PII_") {
		t.Fatalf("nested tool input 'email' was NOT redacted: %v", toolInput["email"])
	}

	// Verify inner JSON tool_calls[].function.arguments rehydrates safely with quotes & newlines.
	quotedTok := sess.GetOrCreate("entity", "Line1\n\"Quoted\" LLC")
	respJSON, _ := json.Marshal(map[string]any{
		"choices": []any{
			map[string]any{
				"message": map[string]any{
					"tool_calls": []any{
						map[string]any{
							"function": map[string]any{
								"name":      "write_memo",
								"arguments": `{"company":"` + quotedTok + `"}`,
							},
						},
					},
				},
			},
		},
	})
	rehydrated, err := RehydrateJSON(respJSON, sess)
	if err != nil {
		t.Fatalf("rehydrate failed: %v", err)
	}
	var check map[string]any
	if err := json.Unmarshal(rehydrated, &check); err != nil {
		t.Fatalf("outer rehydrated JSON invalid: %v", err)
	}
	argsStr := check["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["tool_calls"].([]any)[0].(map[string]any)["function"].(map[string]any)["arguments"].(string)
	var innerArgs map[string]any
	if err := json.Unmarshal([]byte(argsStr), &innerArgs); err != nil {
		t.Fatalf("inner tool arguments JSON corrupted after rehydration: %v (%s)", err, argsStr)
	}
	if innerArgs["company"] != "Line1\n\"Quoted\" LLC" {
		t.Fatalf("inner company mismatch: %q", innerArgs["company"])
	}
}

func TestAdversarialSchemaBypassesBlocked(t *testing.T) {
	eng := detector.NewEngine([]config.CustomEntity{
		{Value: "Acme", Category: "entity", Action: "redact"},
	}, nil)
	blockAll := map[string]bool{
		detector.CatSecret:   true,
		detector.CatIdentity: true,
		detector.CatFinance:  true,
		detector.CatFinanceCard: true,
		detector.CatSecretAssignment: true,
		detector.CatFinanceAccount: true,
		detector.CatHealth:   true,
	}

	// 1. Duplicate JSON keys MUST fail closed!
	dup := `{"model":"gpt-5","messages":[{"role":"user","content":"` + "sk_live_" + "99a8b7c6d5e4f3a2b1c0d9e8f7" + `"}],"messages":[{"role":"user","content":"ok"}]}`
	if _, _, err := InspectAndSanitize([]byte(dup), eng, Options{BlockSet: blockAll}); err == nil {
		t.Fatalf("duplicate JSON keys were NOT rejected!")
	}

	// 2. mimeType + data bypass MUST be caught (both multimodal AND secret scan!)
	mimeBypass := `{"messages":[{"role":"user","content":{"mimeType":"text/plain","data":"STRIPE_KEY=` + "sk_live_" + "99a8b7c6d5e4f3a2b1c0d9e8f7" + `"}}]}`
	_, res, err := InspectAndSanitize([]byte(mimeBypass), eng, Options{BlockSet: blockAll})
	if err != nil || len(res.BlockFindings) == 0 {
		t.Fatalf("mimeType+data secret bypass succeeded! err=%v res=%+v", err, res)
	}

	// 3. Structured key-value context + JSON numbers + map keys MUST be caught!
	structuredCases := []string{
		`{"tool_use":{"input":{"aws_secret_access_key":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}}}`,
		`{"tool_use":{"input":{"mrn":"99482104"}}}`,
		`{"tool_use":{"input":{"resourceType":"Patient"}}}`,
		`{"tool_use":{"input":{"ssn":412345678}}}`,
		`{"tool_use":{"input":{"412-34-5678":true}}}`,
		`{"tool_use":{"input":{"card":4532015112830366}}}`,
	}
	for _, sc := range structuredCases {
		_, res, err := InspectAndSanitize([]byte(sc), eng, Options{BlockSet: blockAll})
		if err != nil || len(res.BlockFindings) == 0 {
			t.Errorf("structured JSON leak bypassed scanner: %s (err=%v res=%+v)", sc, err, res)
		}
	}

	// 4. ReplaceKnown MUST NOT neutralize secret blocking when a vaulted entity is a prefix of a password!
	st := vault.NewStore(time.Hour)
	defer st.Close()
	sess := st.Get("s2")
	sess.GetOrCreate("entity", "Acme")
	pwPayload := `{"messages":[{"role":"user","content":"DB_PASSWORD=AcmeSecret99!"}]}`
	_, res, err = InspectAndSanitize([]byte(pwPayload), eng, Options{
		BlockSet:  blockAll,
		RedactSet: map[string]bool{detector.CatEntity: true},
		Session:   sess,
	})
	if err != nil || len(res.BlockFindings) == 0 {
		t.Fatalf("ReplaceKnown neutralized secret blocking! err=%v res=%+v", err, res)
	}

	// 5. Gemini functionCall.name MUST NOT be mutated!
	gem := `{"contents":[{"parts":[{"functionCall":{"name":"lookup_acme","args":{"target":"Acme"}}}]}]}`
	out, res, err := InspectAndSanitize([]byte(gem), eng, Options{
		BlockSet:  blockAll,
		RedactSet: map[string]bool{detector.CatEntity: true},
		Session:   sess,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"name":"lookup_acme"`) {
		t.Fatalf("Gemini functionCall.name was mutated: %s", string(out))
	}
	if !strings.Contains(string(out), `"target":"AIRLOCK_ENT_01"`) {
		t.Fatalf("Gemini functionCall.args value was NOT redacted: %s", string(out))
	}
}

func TestMultimodalDetectionAcrossProviders(t *testing.T) {
	eng := detector.NewEngine(nil, nil)
	samples := []string{
		`{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"DATA:image/png;base64,iVBORw0KGgo="}}]}]}`,
		`{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0xLjQ="}}]}]}`,
		`{"messages":[{"role":"user","content":[{"type":"input_file","file_url":"https://example.com/tax.pdf"}]}]}`,
		`{"contents":[{"parts":[{"inlineData":{"mimeType":"image/jpeg","data":"/9j/4AAQ"}}]}]}`,
		`{"contents":[{"parts":[{"file_data":{"mime_type":"application/pdf","file_uri":"gs://x/y.pdf"}}]}]}`,
	}
	for _, s := range samples {
		_, res, err := InspectAndSanitize([]byte(s), eng, Options{})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if !res.HasMultimodal {
			t.Errorf("failed to detect multimodal payload: %s", s)
		}
	}
}

func shadowTestOptions(sess *vault.Session, divert bool) Options {
	opts := Options{
		BlockSet: map[string]bool{detector.CatSecret: true},
		RedactSet: map[string]bool{
			detector.CatPIIContact: true,
			detector.CatIdentity:   true,
			detector.CatHealth:     true,
			detector.CatFinance:    true,
		},
		Session: sess,
	}
	if divert {
		opts.DivertSet = map[string]bool{
			detector.CatIdentity: true,
			detector.CatHealth:   true,
			detector.CatFinance:  true,
		}
	}
	return opts
}

func contentPayload(t *testing.T, content string) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"model":    "gpt-5",
		"messages": []any{map[string]any{"role": "user", "content": content}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func contentOf(t *testing.T, out []byte) string {
	t.Helper()
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("output is not valid JSON: %v (%s)", err, out)
	}
	msgs, _ := parsed["messages"].([]any)
	if len(msgs) == 0 {
		t.Fatalf("no messages in output: %s", out)
	}
	s, _ := msgs[0].(map[string]any)["content"].(string)
	return s
}

// TestShadowFindingsDegradeExceptSecrets pins the approved split: shadow
// (encoded / excess) findings hard-block only for the secret category; every
// other category redacts-and-proceeds, or diverts where DivertSet configures it.
func TestShadowFindingsDegradeExceptSecrets(t *testing.T) {
	eng := detector.NewEngine(nil, nil)
	newSess := func() *vault.Session {
		st := vault.NewStore(time.Hour)
		t.Cleanup(st.Close)
		return st.Get("shadow-test")
	}

	// 1. Run-1490 regression: plain + percent-encoded copies of the same
	// email / street address must redact (whole-value), never block.
	t.Run("encoded_pii_contact_redacts_not_blocks", func(t *testing.T) {
		cases := []struct {
			name      string
			content   string
			forbidden []string
		}{
			{
				name:      "email",
				content:   "Reach jane.real@acme.io \u2014 again jane.real%40acme.io end",
				forbidden: []string{"jane.real@acme.io", "jane.real%40acme.io", "%40acme.io"},
			},
			{
				name:      "street_address",
				content:   "Home 742 Evergreen Terrace \u2014 again 742%20Evergreen%20Terrace end",
				forbidden: []string{"742 Evergreen Terrace", "742%20Evergreen%20Terrace", "Evergreen"},
			},
		}
		for _, tc := range cases {
			out, res, err := InspectAndSanitize(contentPayload(t, tc.content), eng, shadowTestOptions(newSess(), true))
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			if len(res.BlockFindings) != 0 {
				t.Fatalf("%s: shadow pii_contact blocked (run-1490 regression): %+v", tc.name, res.BlockFindings)
			}
			if res.ShadowCategories[detector.CatPIIContact] == 0 {
				t.Fatalf("%s: expected ShadowCategories[pii_contact] > 0, got %+v", tc.name, res.ShadowCategories)
			}
			got := contentOf(t, out)
			for _, bad := range tc.forbidden {
				if strings.Contains(got, bad) {
					t.Fatalf("%s: forwarded content still contains %q: %q", tc.name, bad, got)
				}
			}
			if !strings.HasPrefix(got, "AIRLOCK_") || strings.Count(got, " ") != 0 {
				t.Fatalf("%s: expected a single whole-value vault token, got %q", tc.name, got)
			}
		}
	})

	// 2. Encoded/shadow secrets still hard-block, in every form.
	t.Run("encoded_secret_still_blocks", func(t *testing.T) {
		b64Secret := base64.RawURLEncoding.EncodeToString([]byte("STRIPE_KEY=sk_live_" + "99a8b7c6d5e4f3a2b1c0d9e8f7"))
		cases := []struct {
			name    string
			payload []byte
		}{
			{"percent_encoded", contentPayload(t, "100% done key=sk%5Flive%5F"+"99a8b7c6d5e4f3a2b1c0d9e8f7")},
			{"base64", contentPayload(t, "payload: "+b64Secret)},
			{"contextual_percent_encoded", []byte(`{"tool_use":{"input":{"aws_secret_access_key":"wJalrXUtnFEMI%2FK7MDENG%2FbPxRfiCYEXAMPLEKEY"}}}`)},
		}
		for _, tc := range cases {
			out, res, err := InspectAndSanitize(tc.payload, eng, shadowTestOptions(newSess(), true))
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			if len(res.BlockFindings) == 0 {
				t.Fatalf("%s: encoded secret was NOT blocked (out=%s)", tc.name, out)
			}
			foundSecret := false
			for _, f := range res.BlockFindings {
				if f.Category == detector.CatSecret {
					foundSecret = true
				}
			}
			if !foundSecret {
				t.Fatalf("%s: expected a secret block finding, got %+v", tc.name, res.BlockFindings)
			}
			if out != nil {
				t.Fatalf("%s: blocked payload must not produce sanitized output, got %s", tc.name, out)
			}
		}
	})

	// 3. Shadow identity with divert configured -> divert signal, no block,
	// no mutation of the string.
	t.Run("shadow_identity_diverts_when_configured", func(t *testing.T) {
		content := "Check SSN 412\u200b-34\u2060-5678 please"
		out, res, err := InspectAndSanitize(contentPayload(t, content), eng, shadowTestOptions(newSess(), true))
		if err != nil {
			t.Fatal(err)
		}
		if len(res.BlockFindings) != 0 {
			t.Fatalf("shadow identity blocked instead of diverting: %+v", res.BlockFindings)
		}
		if res.DivertCategories[detector.CatIdentity] == 0 {
			t.Fatalf("expected DivertCategories[identity] > 0, got %+v", res.DivertCategories)
		}
		if got := contentOf(t, out); got != content {
			t.Fatalf("diverted string must be returned unmutated: got %q want %q", got, content)
		}
	})

	// 4. Shadow health with divert configured -> divert signal.
	t.Run("shadow_health_diverts_when_configured", func(t *testing.T) {
		content := "Patient MRN%3A 99482104 today"
		out, res, err := InspectAndSanitize(contentPayload(t, content), eng, shadowTestOptions(newSess(), true))
		if err != nil {
			t.Fatal(err)
		}
		if len(res.BlockFindings) != 0 {
			t.Fatalf("shadow health blocked instead of diverting: %+v", res.BlockFindings)
		}
		if res.DivertCategories[detector.CatHealth] == 0 {
			t.Fatalf("expected DivertCategories[health] > 0, got %+v (findings=%+v)", res.DivertCategories, res.BlockFindings)
		}
		if got := contentOf(t, out); got != content {
			t.Fatalf("diverted string must be returned unmutated: got %q want %q", got, content)
		}
	})

	// 5. Same shadow identity/health WITHOUT divert -> whole-value redact.
	t.Run("shadow_identity_health_redact_without_divert", func(t *testing.T) {
		cases := []struct {
			name      string
			content   string
			cat       string
			forbidden []string
		}{
			{"identity", "Check SSN 412\u200b-34\u2060-5678 please", detector.CatIdentity, []string{"412", "5678"}},
			{"health", "Patient MRN%3A 99482104 today", detector.CatHealth, []string{"99482104", "MRN%3A", "MRN"}},
		}
		for _, tc := range cases {
			out, res, err := InspectAndSanitize(contentPayload(t, tc.content), eng, shadowTestOptions(newSess(), false))
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			if len(res.BlockFindings) != 0 {
				t.Fatalf("%s: shadow finding blocked without divert: %+v", tc.name, res.BlockFindings)
			}
			if len(res.DivertCategories) != 0 {
				t.Fatalf("%s: unexpected divert categories without DivertSet: %+v", tc.name, res.DivertCategories)
			}
			if res.RedactedCategories[tc.cat] == 0 {
				t.Fatalf("%s: expected RedactedCategories[%s] > 0, got %+v", tc.name, tc.cat, res.RedactedCategories)
			}
			got := contentOf(t, out)
			for _, bad := range tc.forbidden {
				if strings.Contains(got, bad) {
					t.Fatalf("%s: forwarded content still contains %q: %q", tc.name, bad, got)
				}
			}
			if !strings.HasPrefix(got, "AIRLOCK_") {
				t.Fatalf("%s: expected whole-value vault token, got %q", tc.name, got)
			}
		}
	})

	// 6. BlockSet precedence: a category folded into BlockSet (block_only
	// shape) still blocks in shadow form — ordering invariant pin.
	t.Run("blockset_precedence_over_shadow_degrade", func(t *testing.T) {
		opts := shadowTestOptions(newSess(), true)
		opts.BlockSet[detector.CatPIIContact] = true
		_, res, err := InspectAndSanitize(contentPayload(t, "Reach jane.real@acme.io \u2014 again jane.real%40acme.io end"), eng, opts)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.BlockFindings) == 0 {
			t.Fatalf("pii_contact in BlockSet must block even in shadow form")
		}
	})

	// 7. Thinking blocks are scrubbed like text (round 2): shadow redact
	// degrades to whole-value redaction and drops the signature; the
	// nil-session variant of case 1 still blocks.
	t.Run("thinking_shadow_redacts_and_drops_signature", func(t *testing.T) {
		payload := []byte(`{"model":"claude","messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"Reach jane.real@acme.io \u2014 again jane.real%40acme.io end","signature":"sig_x"}]}]}`)
		out, res, err := InspectAndSanitize(payload, eng, shadowTestOptions(newSess(), true))
		if err != nil {
			t.Fatal(err)
		}
		if len(res.BlockFindings) != 0 {
			t.Fatalf("shadow pii_contact inside thinking must redact, not block: %+v", res.BlockFindings)
		}
		if strings.Contains(string(out), "jane.real") || strings.Contains(string(out), "sig_x") {
			t.Fatalf("thinking forwarded raw or signature kept after mutation: %s", out)
		}
	})
	t.Run("nil_session_shadow_redact_fails_closed", func(t *testing.T) {
		opts := shadowTestOptions(nil, true)
		_, res, err := InspectAndSanitize(contentPayload(t, "Reach jane.real@acme.io \u2014 again jane.real%40acme.io end"), eng, opts)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.BlockFindings) == 0 {
			t.Fatalf("shadow pii_contact with no session must fail closed")
		}
	})
}
