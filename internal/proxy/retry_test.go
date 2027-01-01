package proxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Vibherpunk/airlock/internal/stream"
)

func TestDoUpstreamRetriesTransientStatus(t *testing.T) {
	var hits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"tls handshake timeout"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer up.Close()

	resp, err := doUpstream(context.Background(), up.Client(), true, func() (*http.Request, error) {
		return http.NewRequest(http.MethodPost, up.URL+"/v1/chat/completions", strings.NewReader(`{}`))
	})
	if err != nil {
		t.Fatalf("doUpstream: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"ok":true`) {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	if hits.Load() != 3 {
		t.Fatalf("hits=%d want 3", hits.Load())
	}
}

func TestDoUpstreamNeverRetriesAuth(t *testing.T) {
	var hits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid key"}`))
	}))
	defer up.Close()

	resp, err := doUpstream(context.Background(), up.Client(), true, func() (*http.Request, error) {
		return http.NewRequest(http.MethodPost, up.URL+"/v1/chat/completions", strings.NewReader(`{}`))
	})
	if err != nil {
		t.Fatalf("doUpstream: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status=%d want 401", resp.StatusCode)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits=%d want 1 (no auth retry)", hits.Load())
	}
	if got := streamErrorReason(context.Background(), 401, nil); !strings.Contains(got, "stale key") {
		t.Fatalf("reason=%q", got)
	}
}

func TestStreamErrorReasonClassification(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := streamErrorReason(ctx, 200, errors.New("write broken pipe")); got != "client disconnected" {
		t.Fatalf("client reason=%q", got)
	}
	if got := streamErrorReason(context.Background(), 200, stream.ErrTruncatedStream); got != "upstream stream truncated" {
		t.Fatalf("truncated reason=%q", got)
	}
	if got := streamErrorReason(context.Background(), 200, errors.New("reset")); got != "upstream response error" {
		t.Fatalf("generic reason=%q", got)
	}
}

func TestInferencePath(t *testing.T) {
	for _, p := range []string{"/v1/chat/completions", "/v1/responses", "/v1/messages", "/v1beta/models/x:streamGenerateContent"} {
		if !inferencePath(p) {
			t.Fatalf("%s should be inference", p)
		}
	}
	for _, p := range []string{"/v1/models", "/v1/files", "/health"} {
		if inferencePath(p) {
			t.Fatalf("%s should not be inference", p)
		}
	}
	_ = time.Second
}
