package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Vibherpunk/airlock/internal/config"
)

// cloud_gated + allow_multimodal=false strips image parts to a text
// placeholder and forwards; it must not 403 the session and must
// never forward image bytes. block_only still blocks multimodal,
// and secrets still hard-block even beside an image.
func TestCloudGatedStripsMultimodalInsteadOf403(t *testing.T) {
	cloudHits := 0
	var lastCloudBody string
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cloudHits++
		b, _ := io.ReadAll(r.Body)
		lastCloudBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer cloud.Close()

	p := testPolicy(cloud.URL, "http://127.0.0.1:1", "")
	// Mirror the live infinitary workflow: cloud_gated, multimodal off.
	wf := p.Workflows["accounting-cloud"]
	wf.AllowMultimodal = false
	p.Workflows["infinitary"] = wf
	// block_only workflow for the fail-closed contrast.
	bo := wf
	bo.Mode = config.ModeBlockOnly
	p.Workflows["strict"] = bo
	srv := newTestServerWithPolicy(t, p)

	img := `{"model":"muse-spark-1.3-contributor","messages":[{"role":"user","content":[{"type":"text","text":"email jane.public@acme.io"},{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}]}]}`

	// Repeated small requests on the cloud_gated route all succeed.
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/goose/w/infinitary/openai/v1/chat/completions", strings.NewReader(img))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: expected 200 (strip + forward), got %d (body=%s)", i, rec.Code, rec.Body.String())
		}
	}
	if cloudHits != 3 {
		t.Fatalf("expected 3 upstream hits, got %d", cloudHits)
	}
	if !strings.Contains(lastCloudBody, "[image removed by Airlock]") {
		t.Errorf("placeholder missing upstream: %s", lastCloudBody)
	}
	for _, leak := range []string{"data:image", "iVBORw0KGgo=", "jane.public@acme.io"} {
		if strings.Contains(lastCloudBody, leak) {
			t.Errorf("leaked %q upstream: %s", leak, lastCloudBody)
		}
	}

	// block_only still hard-blocks multimodal.
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/goose/w/strict/openai/v1/chat/completions", strings.NewReader(img))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("block_only: expected 403, got %d", rec.Code)
	}
	if cloudHits != 3 {
		t.Fatalf("block_only request reached upstream")
	}

	// A secret beside an image still hard-blocks on cloud_gated.
	secretImg := `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"` + "sk_live_" + "99a8b7c6d5e4f3a2b1c0d9e8f7" + `"},{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}]}]}`
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/goose/w/infinitary/openai/v1/chat/completions", strings.NewReader(secretImg))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("secret+image: expected 403, got %d", rec.Code)
	}
	if cloudHits != 3 {
		t.Fatalf("secret request reached upstream")
	}
}
