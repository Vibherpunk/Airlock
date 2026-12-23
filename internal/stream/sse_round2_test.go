package stream

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/Vibherpunk/airlock/internal/vault"
)

// Thinking/reasoning deltas rehydrate like text (round 2); signature deltas
// stay opaque.
func TestRound2ThinkingAndReasoningDeltaRehydration(t *testing.T) {
	st := vault.NewStore(time.Hour)
	defer st.Close()
	sess := st.Get("round2")
	tok := sess.GetOrCreate("person", "Jane Public")

	anthropic := "event: content_block_delta\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"about ` + tok + ` today"}}` + "\n\n" +
		"event: content_block_delta\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"sig_` + tok + `"}}` + "\n\n" +
		"event: content_block_stop\n" +
		`data: {"type":"content_block_stop","index":0}` + "\n\n"
	var out bytes.Buffer
	if err := RehydrateSSE(&out, strings.NewReader(anthropic), sess, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "about Jane Public today") {
		t.Fatalf("thinking_delta not rehydrated: %s", out.String())
	}
	if !strings.Contains(out.String(), "sig_"+tok) {
		t.Fatalf("signature_delta must stay opaque: %s", out.String())
	}

	openai := `data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{"reasoning_content":"about ` + tok + `"}}]}` + "\n\n" +
		`data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}` + "\n\n" +
		"data: [DONE]\n\n"
	out.Reset()
	if err := RehydrateSSE(&out, strings.NewReader(openai), sess, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "about Jane Public") {
		t.Fatalf("reasoning_content delta not rehydrated: %s", out.String())
	}
}
