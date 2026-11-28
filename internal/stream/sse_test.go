package stream

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Vibherpunk/airlock/internal/vault"
)

func TestSSESplitTokenRehydrationAndJSONEscaping(t *testing.T) {
	st := vault.NewStore(time.Hour)
	defer st.Close()
	sess := st.Get("s1")
	tok := sess.GetOrCreate("entity", "Acme \"Alpha\"\nHoldings LLC")

	chunks := []string{
		"Contact ",
		tok[:3],
		tok[3:8],
		tok[8:11],
		tok[11:],
		" today. Choice A", // trailing "A" is a prefix of AIRLOCK_ -> MUST flush before finish_reason!
	}

	var sseIn strings.Builder
	for _, c := range chunks {
		evt := map[string]any{
			"id":      "chatcmpl-123",
			"object":  "chat.completion.chunk",
			"created": 1700000000,
			"model":   "gpt-test",
			"choices": []any{
				map[string]any{"index": 0, "delta": map[string]any{"content": c}},
			},
		}
		b, _ := json.Marshal(evt)
		sseIn.WriteString("data: " + string(b) + "\n\n")
	}
	sseIn.WriteString("data: {\"id\":\"chatcmpl-123\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-test\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n")
	sseIn.WriteString("data: [DONE]\n\n")

	var out bytes.Buffer
	if err := RehydrateSSE(&out, strings.NewReader(sseIn.String()), sess, nil); err != nil {
		t.Fatalf("RehydrateSSE failed: %v", err)
	}

	var combined strings.Builder
	sawFinish := false
	for _, line := range strings.Split(out.String(), "\n") {
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		payload := strings.TrimPrefix(line, "data: ")
		if payload == "[DONE]" {
			continue
		}
		var evt map[string]any
		if err := json.Unmarshal([]byte(payload), &evt); err != nil {
			t.Fatalf("invalid JSON in rehydrated SSE frame: %v -> %s", err, payload)
		}
		if evt["id"] == nil || evt["created"] == nil {
			t.Fatalf("OpenAI chunk missing required id/created: %s", payload)
		}
		ch := evt["choices"].([]any)[0].(map[string]any)
		if ch["finish_reason"] != nil {
			sawFinish = true
		}
		delta := ch["delta"].(map[string]any)
		if s, ok := delta["content"].(string); ok && s != "" {
			if sawFinish {
				t.Fatalf("content delta emitted AFTER finish_reason!")
			}
			combined.WriteString(s)
		}
	}

	want := "Contact Acme \"Alpha\"\nHoldings LLC today. Choice A"
	if combined.String() != want {
		t.Fatalf("got %q, want %q", combined.String(), want)
	}
}

func TestAnthropicSSEFramingPreservedOnBlockStopFlush(t *testing.T) {
	st := vault.NewStore(time.Hour)
	defer st.Close()
	sess := st.Get("s2")
	sess.GetOrCreate("entity", "Acme \"Quoted\" LLC")

	// Ends in "AI" (held prefix) right before content_block_stop AND tool input_json_delta with quotes!
	in := strings.Join([]string{
		"event: content_block_delta",
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello AI"}}`,
		"",
		"event: content_block_stop",
		`data: {"type":"content_block_stop","index":0}`,
		"",
		"event: content_block_delta",
		`data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"org\":\"AIR"}}`,
		"",
		"event: content_block_delta",
		`data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"LOCK_ENT_01\"}"}}`,
		"",
		"event: content_block_stop",
		`data: {"type":"content_block_stop","index":1}`,
		"",
		"event: message_stop",
		`data: {"type":"message_stop"}`,
		"",
	}, "\n")

	var out bytes.Buffer
	if err := RehydrateSSE(&out, strings.NewReader(in), sess, nil); err != nil {
		t.Fatalf("RehydrateSSE anthropic failed: %v", err)
	}

	// Parse SSE blocks strictly: every block with content_block_stop MUST still have event: content_block_stop!
	blocks := strings.Split(strings.TrimSpace(out.String()), "\n\n")
	var textOut, toolJSON strings.Builder
	stopEvents := 0
	for _, blk := range blocks {
		var evName, data string
		for _, line := range strings.Split(blk, "\n") {
			if strings.HasPrefix(line, "event: ") {
				evName = strings.TrimPrefix(line, "event: ")
			} else if strings.HasPrefix(line, "data: ") {
				data = strings.TrimPrefix(line, "data: ")
			}
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(data), &obj); err != nil {
			t.Fatalf("invalid JSON block: %v -> %s", err, blk)
		}
		if obj["type"] == "content_block_stop" {
			if evName != "content_block_stop" {
				t.Fatalf("SSE framing corrupted! expected event: content_block_stop, got %q in block:\n%s", evName, blk)
			}
			stopEvents++
		}
		if obj["type"] == "content_block_delta" {
			d := obj["delta"].(map[string]any)
			if d["type"] == "text_delta" {
				textOut.WriteString(d["text"].(string))
			} else if d["type"] == "input_json_delta" {
				toolJSON.WriteString(d["partial_json"].(string))
			}
		}
	}
	if stopEvents != 2 {
		t.Fatalf("expected 2 content_block_stop events, got %d", stopEvents)
	}
	if textOut.String() != "Hello AI" {
		t.Fatalf("trailing 'AI' was dropped! got %q", textOut.String())
	}
	var parsedTool map[string]any
	if err := json.Unmarshal([]byte(toolJSON.String()), &parsedTool); err != nil {
		t.Fatalf("inner Anthropic input_json_delta corrupted by quotes! err=%v json=%s", err, toolJSON.String())
	}
	if parsedTool["org"] != "Acme \"Quoted\" LLC" {
		t.Fatalf("tool org mismatch: %q", parsedTool["org"])
	}
}

func TestOpenAIResponsesAndGeminiSSEFlush(t *testing.T) {
	st := vault.NewStore(time.Hour)
	defer st.Close()
	sess := st.Get("s3")
	sess.GetOrCreate("entity", "Acme LLC")

	// OpenAI Responses API ending with held "AI"
	respIn := "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"Using AI\"}\n\n" +
		"event: response.output_text.done\ndata: {\"type\":\"response.output_text.done\",\"text\":\"AIRLOCK_ENT_01 Using AI\"}\n\n"
	var respOut bytes.Buffer
	if err := RehydrateSSE(&respOut, strings.NewReader(respIn), sess, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(respOut.String(), `"delta":"AI"`) || !strings.Contains(respOut.String(), `"text":"Acme LLC Using AI"`) {
		t.Fatalf("Responses API flush/rehydrate failed:\n%s", respOut.String())
	}

	// Gemini SSE ending with held "A" + functionCall.args
	gemIn := "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Option A\"},{\"functionCall\":{\"name\":\"f\",\"args\":{\"org\":\"AIRLOCK_ENT_01\"}}}]}}]}\n\n"
	var gemOut bytes.Buffer
	if err := RehydrateSSE(&gemOut, strings.NewReader(gemIn), sess, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gemOut.String(), `"text":"A"`) || !strings.Contains(gemOut.String(), `"org":"Acme LLC"`) {
		t.Fatalf("Gemini SSE flush/functionCall failed:\n%s", gemOut.String())
	}
}
