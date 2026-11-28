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

func TestAnthropicThinkingSignatureUntouchedAndNestedToolNameScanned(t *testing.T) {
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
	if thinking["thinking"] != "Internal note mentioning Acme Holdings LLC" || thinking["signature"] != "sig_cryptographic_abc123" {
		t.Fatalf("thinking block was mutated! %+v", thinking)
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
