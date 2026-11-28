package detector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSystem1Router(t *testing.T) {
	srvLocal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"route\":\"local\"}"}}]}`))
	}))
	defer srvLocal.Close()

	r := NewSystem1Router(srvLocal.URL, "local-qwen", "", nil)
	if !r.ShouldRouteLocal(context.Background(), "Reconcile QBO profit and loss statement for Q3") {
		t.Fatalf("expected ShouldRouteLocal=true")
	}

	srvCloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"route\":\"cloud\"}"}}]}`))
	}))
	defer srvCloud.Close()

	r2 := NewSystem1Router(srvCloud.URL, "local-qwen", "", nil)
	if r2.ShouldRouteLocal(context.Background(), "Refactor this Go HTTP handler to use context") {
		t.Fatalf("expected ShouldRouteLocal=false")
	}

	// Unreachable backend fails safe to false.
	down := NewSystem1Router("http://127.0.0.1:1", "local-qwen", "", nil)
	if down.ShouldRouteLocal(context.Background(), "Refactor this Go HTTP handler") {
		t.Fatalf("expected false when unreachable")
	}
}
