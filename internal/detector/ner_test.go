package detector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLocalNERExtractAndFailOpen(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"entities\":[{\"value\":\"Sarah Jenkins\",\"category\":\"person\"},{\"value\":\"Hallucinated Corp\",\"category\":\"org\"}]}"}}]}`))
	}))
	defer srv.Close()

	ner := NewLocalNER(srv.URL, "local-qwen", "", nil)
	got := ner.Extract(context.Background(), "Please send the contract to Sarah Jenkins today.")
	if len(got) != 1 || got[0].Value != "Sarah Jenkins" || got[0].Category != "person" {
		t.Fatalf("unexpected NER output: %+v", got)
	}

	// Unreachable backend must fail open (return nil) without erroring.
	down := NewLocalNER("http://127.0.0.1:1", "local-qwen", "", nil)
	if res := down.Extract(context.Background(), "Please send the contract to Sarah Jenkins today."); res != nil {
		t.Fatalf("expected nil on unreachable NER backend, got %+v", res)
	}
}
