package stream

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Vibherpunk/airlock/internal/vault"
)

func TestTruncatedStreamDetectedNoTokens(t *testing.T) {
	in := "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"partial\"}}]}\n\n"
	var out bytes.Buffer
	err := RehydrateSSEChecked(&out, strings.NewReader(in), nil, nil, true)
	if !errors.Is(err, ErrTruncatedStream) {
		t.Fatalf("err=%v want ErrTruncatedStream", err)
	}
}

func TestCompleteStreamPassesChecked(t *testing.T) {
	in := "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
	var out bytes.Buffer
	if err := RehydrateSSEChecked(&out, strings.NewReader(in), nil, nil, true); err != nil {
		t.Fatalf("err=%v", err)
	}
	if !strings.Contains(out.String(), "[DONE]") {
		t.Fatalf("out=%q", out.String())
	}
}

func TestTruncatedStreamDetectedWithTokens(t *testing.T) {
	st := vault.NewStore(time.Hour)
	defer st.Close()
	sess := st.Get("s-trunc")
	_ = sess.GetOrCreate("entity", "Acme Holdings LLC")
	in := "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"partial answer\"}}]}\n\n"
	var out bytes.Buffer
	err := RehydrateSSEChecked(&out, strings.NewReader(in), sess, nil, true)
	if !errors.Is(err, ErrTruncatedStream) {
		t.Fatalf("err=%v want ErrTruncatedStream", err)
	}
}

func TestUncheckedStreamKeepsLegacyBehavior(t *testing.T) {
	in := "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"partial\"}}]}\n\n"
	var out bytes.Buffer
	if err := RehydrateSSE(&out, strings.NewReader(in), nil, nil); err != nil {
		t.Fatalf("legacy err=%v", err)
	}
}
