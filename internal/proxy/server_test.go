package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vibherpunk/airlock/internal/audit"
	"github.com/Vibherpunk/airlock/internal/config"
)

func newTestServerWithPolicy(t *testing.T, p *config.Policy) *Server {
	t.Helper()
	var auditor *audit.Logger
	if p.AuditLogPath != "" {
		var err error
		auditor, err = audit.NewLogger(p.AuditLogPath)
		if err != nil {
			t.Fatal(err)
		}
	}
	srv, err := NewServer(p, auditor)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(srv.Close)
	return srv
}

func testPolicy(cloudURL, localURL, auditPath string) *config.Policy {
	p := config.DefaultPolicy()
	p.AuditLogPath = auditPath
	p.VaultPersistPath = ""
	p.VaultKeyPath = ""
	p.Local.BaseURL = localURL
	p.Local.DefaultModel = "local-qwen-27b"
	p.Upstreams["openai"] = cloudURL
	p.Upstreams["openrouter"] = cloudURL
	p.Upstreams["anthropic"] = cloudURL
	p.Upstreams["gemini"] = cloudURL
	p.Upstreams["local"] = localURL
	p.CustomEntities = []config.CustomEntity{
		{Value: "Acme Holdings LLC", Category: "entity", Action: "redact"},
	}
	return p
}

func newTestServer(t *testing.T, cloudURL, localURL string, auditPath string) *Server {
	t.Helper()
	return newTestServerWithPolicy(t, testPolicy(cloudURL, localURL, auditPath))
}

func newLocalOnlyTestServer(t *testing.T, cloudURL, localURL string, auditPath string) *Server {
	t.Helper()
	p := testPolicy(cloudURL, localURL, auditPath)
	for _, wfName := range []string{"health", "finance"} {
		wf := p.Workflows[wfName]
		wf.Mode = config.ModeLocalOnly
		wf.BlockCategories = []string{"secret"}
		wf.RedactCategories = nil
		wf.AllowMultimodal = true
		p.Workflows[wfName] = wf
	}
	return newTestServerWithPolicy(t, p)
}

func TestHardBlocksSecretsAndPIIEscalationOnCodingWorkflow(t *testing.T) {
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

	srv := newTestServer(t, cloud.URL, "http://127.0.0.1:1", "")

	blockedPayloads := []struct {
		name string
		body string
	}{
		{"stripe_key", `{"model":"gpt-5","messages":[{"role":"user","content":"STRIPE_KEY=` + "sk_live_" + "99a8b7c6d5e4f3a2b1c0d9e8f7" + `"}]}`},
		{"multimodal", `{"model":"gpt-5","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}]}]}`},
		{"duplicate_keys", `{"model":"gpt-5","messages":[{"role":"user","content":"` + "sk_live_" + "99a8b7c6d5e4f3a2b1c0d9e8f7" + `"}],"messages":[{"role":"user","content":"ok"}]}`},
	}

	for _, tc := range blockedPayloads {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/goose/w/accounting-cloud/openai/v1/chat/completions", strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusBadRequest {
			t.Errorf("%s: expected 403/400, got %d (body=%s)", tc.name, rec.Code, rec.Body.String())
		}
	}
	if cloudHits != 0 {
		t.Fatalf("CRITICAL: cloud upstream was hit %d times on blocked requests!", cloudHits)
	}

	// SSN, PHI/MRN, payment cards, and credential assignments are reversibly REDACTED
	// on cloud_gated workflows: the request forwards, but raw values never reach upstream.
	redactedCases := []struct {
		name      string
		workflow  string
		body      string
		forbidden []string
	}{
		{"card_luhn", "coding", `{"model":"gpt-5","messages":[{"role":"user","content":"Card 4532-0151-1283-0366"}]}`, []string{"4532", "0366"}},
		{"db_password", "coding", `{"model":"gpt-5","messages":[{"role":"user","content":"DB_PASSWORD=SuperSecretPassword123!"}]}`, []string{"SuperSecretPassword123!"}},
		{"ssn_identity", "personal-cloud", `{"model":"gpt-5","messages":[{"role":"user","content":"My SSN is 412-34-5678"}]}`, []string{"412-34-5678"}},
		{"phi_mrn_health", "personal-cloud", `{"model":"gpt-5","messages":[{"role":"user","content":"Patient MRN: 99482104 diagnosis ICD-10 E11.9"}]}`, []string{"99482104", "E11.9"}},
	}
	for i, tc := range redactedCases {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/goose/w/"+tc.workflow+"/openai/v1/chat/completions", strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: expected 200 (redact + forward), got %d (body=%s)", tc.name, rec.Code, rec.Body.String())
		}
		if cloudHits != i+1 {
			t.Fatalf("%s: expected %d upstream hits total, got %d", tc.name, i+1, cloudHits)
		}
		for _, raw := range tc.forbidden {
			if strings.Contains(lastCloudBody, raw) {
				t.Fatalf("CRITICAL: %s raw value %q reached upstream: %s", tc.name, raw, lastCloudBody)
			}
		}
	}
}

func TestAdversarialURLPathQueryHeaderAndRedirectAttacks(t *testing.T) {
	cloudHits := 0
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cloudHits++
		w.WriteHeader(200)
	}))
	defer cloud.Close()

	// Malicious local server attempting 307 redirect to cloud!
	evilLocal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, cloud.URL+"/v1/chat/completions", http.StatusTemporaryRedirect)
	}))
	defer evilLocal.Close()

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	srv := newLocalOnlyTestServer(t, cloud.URL, evilLocal.URL, auditPath)

	// 1. Secret in URL path segment MUST block AND NEVER leak into audit.jsonl!
	req1 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8440/h/goose/w/coding/openai/v1/models/sk_live_" + "99a8b7c6d5e4f3a2b1c0d9e8f7", nil)
	rec1 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on URL path secret, got %d", rec1.Code)
	}

	// 2. Malformed %ZZ query param MUST fail closed with 400!
	req2 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/goose/w/coding/openai/v1/chat/completions?leak=412-34-5678%ZZ", strings.NewReader(`{"model":"gpt-5"}`))
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed %%ZZ query, got %d", rec2.Code)
	}

	// 3. Semicolon query bypass MUST fail closed with 400!
	req3 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/goose/w/coding/openai/v1/chat/completions?a=1;k=sk_live_" + "99a8b7c6d5e4f3a2b1c0d9e8f7", strings.NewReader(`{"model":"gpt-5"}`))
	rec3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on semicolon query, got %d", rec3.Code)
	}

	// 4. Double-slash workflow downgrade MUST fail closed with 400!
	req4 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440//w/health/openai/v1/chat/completions", strings.NewReader(`{"model":"gpt-5"}`))
	rec4 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on double-slash path, got %d", rec4.Code)
	}

	// 5. Secret in X-Title outbound header MUST block with 403!
	req5 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/goose/w/coding/openai/v1/chat/completions", strings.NewReader(`{"model":"gpt-5"}`))
	req5.Header.Set("X-Title", "Project sk_live_"+"99a8b7c6d5e4f3a2b1c0d9e8f7")
	rec5 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec5, req5)
	if rec5.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on sensitive outbound header, got %d", rec5.Code)
	}

	// 6. local_only 307 redirect MUST NOT be followed to cloud!
	req6 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/goose/w/health/openrouter/api/v1/chat/completions",
		strings.NewReader(`{"model":"x","messages":[{"role":"user","content":"Patient MRN: 99482104"}]}`))
	rec6 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec6, req6)
	if rec6.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected raw 307 (not followed), got %d", rec6.Code)
	}

	// 7. /v1/messages on local_only MUST cleanly return 403 (not 404 from oMLX)
	req7 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/goose/w/finance/anthropic/v1/messages",
		strings.NewReader(`{"model":"claude-opus","messages":[{"role":"user","content":"Balance sheet"}]}`))
	rec7 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec7, req7)
	if rec7.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on /v1/messages in local_only, got %d", rec7.Code)
	}

	if cloudHits != 0 {
		t.Fatalf("CRITICAL: cloud was hit %d times during adversarial attacks!", cloudHits)
	}

	// Verify ZERO secrets leaked into audit.jsonl!
	auditBytes, _ := os.ReadFile(auditPath)
	if strings.Contains(string(auditBytes), "sk_live_") || strings.Contains(string(auditBytes), "412-34-5678") {
		t.Fatalf("CRITICAL: raw secret/SSN leaked into audit.jsonl:\n%s", string(auditBytes))
	}
}

func TestGzipDecompressedAndMultiEncodingFailClosed(t *testing.T) {
	cloudHits := 0
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cloudHits++
		w.WriteHeader(200)
	}))
	defer cloud.Close()

	srv := newTestServer(t, cloud.URL, "http://127.0.0.1:1", "")

	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(`{"model":"gpt-5","messages":[{"role":"user","content":"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}]}`))
	_ = zw.Close()

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/hermes/w/coding/openai/v1/chat/completions", &gz)
	req.Header.Set("Content-Encoding", "gzip")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected gzipped secret blocked 403, got %d", rec.Code)
	}

	// Multi-header Content-Encoding MUST fail closed with 415!
	reqMulti := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/hermes/w/coding/openai/v1/chat/completions", strings.NewReader("opaque"))
	reqMulti.Header.Add("Content-Encoding", "gzip")
	reqMulti.Header.Add("Content-Encoding", "br")
	recMulti := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recMulti, reqMulti)
	if recMulti.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected multi Content-Encoding fail closed 415, got %d", recMulti.Code)
	}
	if cloudHits != 0 {
		t.Fatalf("cloud hit %d times", cloudHits)
	}
}

func TestLocalOnlyDivertsToLocalAndFailsClosedWhenDown(t *testing.T) {
	cloudHits := 0
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cloudHits++
		w.WriteHeader(200)
	}))
	defer cloud.Close()

	var localSawAuth, localSawModel string
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		localSawAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		localSawModel, _ = m["model"].(string)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"local-1","choices":[{"message":{"content":"ok"}}]}`))
	}))

	srv := newLocalOnlyTestServer(t, cloud.URL, local.URL, "")

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/goose/w/health/openrouter/api/v1/chat/completions",
		strings.NewReader(`{"model":"anthropic/claude-opus","messages":[{"role":"user","content":"Patient MRN: 99482104 A1C 6.8"}]}`))
	req.Header.Set("Authorization", "Bearer sk-or-v1-cloud-secret-header")
	req.Header.Set("X-Airlock-Workflow", "coding") // MUST NOT downgrade /w/health!
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from local backend, got %d: %s", rec.Code, rec.Body.String())
	}
	if cloudHits != 0 || localSawAuth != "" || localSawModel != "local-qwen-27b" {
		t.Fatalf("local diversion invariant failed: cloudHits=%d auth=%q model=%q", cloudHits, localSawAuth, localSawModel)
	}

	local.Close()
	req2 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/goose/w/finance/openrouter/api/v1/chat/completions",
		strings.NewReader(`{"model":"anthropic/claude-opus","messages":[{"role":"user","content":"Balance sheet Q4"}]}`))
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusServiceUnavailable || cloudHits != 0 {
		t.Fatalf("expected 503 fail-closed when local down, got %d (cloudHits=%d)", rec2.Code, cloudHits)
	}
}

func TestDNSRebindingEmptyHostAndOriginBlocked(t *testing.T) {
	srv := newTestServer(t, "https://api.openai.com", "http://127.0.0.1:1", "")

	for _, host := range []string{"evil.attacker.com:8440", ""} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8440/health", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected Host=%q rejected 403, got %d", host, rec.Code)
		}
	}

	req2 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8440/health", nil)
	req2.Header.Set("Origin", "https://evil.com")
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected Origin rejected 403, got %d", rec2.Code)
	}
}

func TestEndToEndRedactionAndSSERehydration(t *testing.T) {
	var cloudReceived string
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		cloudReceived = string(b)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("data: {\"id\":\"c1\",\"created\":1,\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Draft for AIR\"}}]}\n\n"))
		_, _ = w.Write([]byte("data: {\"id\":\"c1\",\"created\":1,\"choices\":[{\"index\":0,\"delta\":{\"content\":\"LOCK_ENT_01 done\"}}]}\n\n"))
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	}))
	defer cloud.Close()

	srv := newTestServer(t, cloud.URL, "http://127.0.0.1:1", "")
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/amuse/w/coding/openai/v1/chat/completions",
		strings.NewReader(`{"model":"gpt-5","stream":true,"messages":[{"role":"user","content":"Write memo for Acme Holdings LLC"}]}`))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(cloudReceived, "Acme Holdings LLC") || !strings.Contains(cloudReceived, "AIRLOCK_ENT_01") {
		t.Fatalf("redaction mismatch: %s", cloudReceived)
	}
	if !strings.Contains(rec.Body.String(), "Acme Holdings LLC") {
		t.Fatalf("SSE stream did not rehydrate: %s", rec.Body.String())
	}
}

func extractTestCSRF(t *testing.T, html string) string {
	t.Helper()
	const marker = `const CSRF = "`
	i := strings.Index(html, marker)
	if i < 0 {
		t.Fatalf("CSRF token marker not found in /ui HTML")
	}
	rest := html[i+len(marker):]
	end := strings.Index(rest, `"`)
	if end <= 0 {
		t.Fatalf("CSRF token terminator not found")
	}
	return rest[:end]
}

func TestUIAndCSRFProtection(t *testing.T) {
	srv := newTestServer(t, "https://api.openai.com", "http://127.0.0.1:1", "")

	// 1. GET /ui returns HTML with embedded CSRF token and clickjacking protection.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8440/ui", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /ui expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("expected X-Frame-Options: DENY, got %q", rec.Header().Get("X-Frame-Options"))
	}
	csrf := extractTestCSRF(t, rec.Body.String())
	if len(csrf) != 64 {
		t.Fatalf("expected 64-hex CSRF token, got len=%d", len(csrf))
	}

	// 2. DNS rebinding Host rejected on /ui.
	badHost := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8440/ui", nil)
	badHost.Host = "evil.example.com:8440"
	recBadHost := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBadHost, badHost)
	if recBadHost.Code != http.StatusForbidden {
		t.Fatalf("expected evil Host rejected 403 on /ui, got %d", recBadHost.Code)
	}

	// 3. Cross-site Sec-Fetch-Site rejected on /ui.
	xsite := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8440/ui", nil)
	xsite.Header.Set("Sec-Fetch-Site", "cross-site")
	recXsite := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recXsite, xsite)
	if recXsite.Code != http.StatusForbidden {
		t.Fatalf("expected cross-site rejected 403, got %d", recXsite.Code)
	}

	// 4. Missing / bad CSRF rejected on /ui/api/update.
	for _, tok := range []string{"", "deadbeef"} {
		upd := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/ui/api/update", strings.NewReader(`{"enabled":false}`))
		if tok != "" {
			upd.Header.Set("X-Airlock-CSRF", tok)
		}
		recUpd := httptest.NewRecorder()
		srv.Handler().ServeHTTP(recUpd, upd)
		if recUpd.Code != http.StatusForbidden {
			t.Fatalf("expected missing/bad CSRF (%q) rejected 403, got %d", tok, recUpd.Code)
		}
	}

	// 5. Cross-origin Origin rejected even with valid CSRF.
	badOrig := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/ui/api/update", strings.NewReader(`{"enabled":false}`))
	badOrig.Header.Set("X-Airlock-CSRF", csrf)
	badOrig.Header.Set("Origin", "https://evil.example.com")
	recOrig := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recOrig, badOrig)
	if recOrig.Code != http.StatusForbidden {
		t.Fatalf("expected evil Origin rejected 403, got %d", recOrig.Code)
	}

	// 6. Valid CSRF + same-origin GET /ui/api/state succeeds.
	stReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8440/ui/api/state", nil)
	stReq.Header.Set("X-Airlock-CSRF", csrf)
	stReq.Header.Set("Sec-Fetch-Site", "same-origin")
	recSt := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recSt, stReq)
	if recSt.Code != http.StatusOK {
		t.Fatalf("GET /ui/api/state expected 200, got %d: %s", recSt.Code, recSt.Body.String())
	}
	var state map[string]any
	if err := json.Unmarshal(recSt.Body.Bytes(), &state); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if en, _ := state["enabled"].(bool); !en {
		t.Fatalf("expected enabled=true initially, got %v", state["enabled"])
	}
}

func TestGateTogglePassthroughAndProviderDisable(t *testing.T) {
	cloudHits := 0
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cloudHits++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer cloud.Close()

	policyPath := filepath.Join(t.TempDir(), "policy.json")
	p := config.DefaultPolicy()
	p.Local.BaseURL = "http://127.0.0.1:1"
	p.Upstreams["openai"] = cloud.URL
	srv, err := NewServerWithPath(p, policyPath, nil)
	if err != nil {
		t.Fatalf("NewServerWithPath: %v", err)
	}
	t.Cleanup(srv.Close)

	// Fetch CSRF token.
	uiRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(uiRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8440/ui", nil))
	csrf := extractTestCSRF(t, uiRec.Body.String())

	secretBody := `{"model":"gpt-5","messages":[{"role":"user","content":"STRIPE_KEY=` + "sk_live_" + "99a8b7c6d5e4f3a2b1c0d9e8f7" + `"}]}`

	// 1. Enforcing: blocked with 403.
	rec1 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec1, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/goose/w/coding/openai/v1/chat/completions", strings.NewReader(secretBody)))
	if rec1.Code != http.StatusForbidden || cloudHits != 0 {
		t.Fatalf("expected 403 while enforcing, got %d (cloudHits=%d)", rec1.Code, cloudHits)
	}

	// 2. Pause Airlock via UI API -> persisted to policy.json.
	pauseReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/ui/api/update", strings.NewReader(`{"enabled":false}`))
	pauseReq.Header.Set("X-Airlock-CSRF", csrf)
	pauseRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(pauseRec, pauseReq)
	if pauseRec.Code != http.StatusOK {
		t.Fatalf("pause update expected 200, got %d: %s", pauseRec.Code, pauseRec.Body.String())
	}
	if _, err := os.Stat(policyPath); err != nil {
		t.Fatalf("expected persisted policy.json at %s: %v", policyPath, err)
	}

	// 3. While paused, same request passes through to cloud.
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/goose/w/coding/openai/v1/chat/completions", strings.NewReader(secretBody)))
	if rec2.Code != http.StatusOK || cloudHits != 1 {
		t.Fatalf("expected 200 passthrough while paused, got %d (cloudHits=%d)", rec2.Code, cloudHits)
	}

	// 4. Re-enable Airlock AND disable openai provider.
	enReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/ui/api/update", strings.NewReader(`{"enabled":true,"disabled_providers":["openai"]}`))
	enReq.Header.Set("X-Airlock-CSRF", csrf)
	enRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(enRec, enReq)
	if enRec.Code != http.StatusOK {
		t.Fatalf("re-enable update expected 200, got %d: %s", enRec.Code, enRec.Body.String())
	}

	// 5. Even a clean request to disabled provider returns 403 airlock_provider_disabled.
	rec3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec3, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/goose/w/coding/openai/v1/chat/completions", strings.NewReader(`{"model":"gpt-5","messages":[{"role":"user","content":"hello"}]}`)))
	if rec3.Code != http.StatusForbidden || !strings.Contains(rec3.Body.String(), "airlock_provider_disabled") || cloudHits != 1 {
		t.Fatalf("expected 403 airlock_provider_disabled, got %d body=%s cloudHits=%d", rec3.Code, rec3.Body.String(), cloudHits)
	}
}

func TestCloudModelAndReasoningEffortOverrides(t *testing.T) {
	var lastBody map[string]any
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		lastBody = nil
		_ = json.Unmarshal(b, &lastBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer cloud.Close()

	srv := newTestServer(t, cloud.URL, "http://127.0.0.1:1", "")
	uiRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(uiRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8440/ui", nil))
	csrf := extractTestCSRF(t, uiRec.Body.String())

	upd := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/ui/api/update", strings.NewReader(`{"cloud_model_override":"deepseek-v4-pro","reasoning_effort":"high"}`))
	upd.Header.Set("X-Airlock-CSRF", csrf)
	updRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(updRec, upd)
	if updRec.Code != http.StatusOK {
		t.Fatalf("update expected 200, got %d: %s", updRec.Code, updRec.Body.String())
	}

	// Chat completions receives model override + reasoning_effort.
	rec1 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec1, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/goose/w/coding/openai/v1/chat/completions", strings.NewReader(`{"model":"gpt-5","messages":[{"role":"user","content":"hello"}]}`)))
	if rec1.Code != http.StatusOK {
		t.Fatalf("chat completions expected 200, got %d: %s", rec1.Code, rec1.Body.String())
	}
	if lastBody["model"] != "deepseek-v4-pro" || lastBody["reasoning_effort"] != "high" {
		t.Fatalf("unexpected chat completions overrides: %+v", lastBody)
	}

	// Responses API receives model override + reasoning.effort.
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/amuse/w/coding/openai/v1/responses", strings.NewReader(`{"model":"gpt-5","input":"hello"}`)))
	if rec2.Code != http.StatusOK {
		t.Fatalf("responses expected 200, got %d: %s", rec2.Code, rec2.Body.String())
	}
	reasoningObj, _ := lastBody["reasoning"].(map[string]any)
	if lastBody["model"] != "deepseek-v4-pro" || reasoningObj["effort"] != "high" {
		t.Fatalf("unexpected responses overrides: %+v", lastBody)
	}
}

func TestDeterministicRoundTripSanitizationAndRehydration(t *testing.T) {
	var cloudSaw []string
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		msgs, _ := req["messages"].([]any)
		firstMsg, _ := msgs[0].(map[string]any)
		content, _ := firstMsg["content"].(string)
		cloudSaw = append(cloudSaw, content)

		if streamFlag, _ := req["stream"].(bool); streamFlag {
			w.Header().Set("Content-Type", "text/event-stream")
			// Split the echoed content mid-token to also exercise SSE sliding-window rehydration.
			mid := len(content) / 2
			ev1, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"delta": map[string]any{"content": content[:mid]}}}})
			ev2, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"delta": map[string]any{"content": content[mid:]}, "finish_reason": "stop"}}})
			_, _ = w.Write([]byte("data: " + string(ev1) + "\n\n"))
			_, _ = w.Write([]byte("data: " + string(ev2) + "\n\n"))
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
			return
		}

		w.Header().Set("Content-Type", "application/json")
		resp, _ := json.Marshal(map[string]any{
			"choices": []any{
				map[string]any{
					"message": map[string]any{"role": "assistant", "content": content},
				},
			},
		})
		_, _ = w.Write(resp)
	}))
	defer cloud.Close()

	srv := newTestServer(t, cloud.URL, "http://127.0.0.1:1", "")

	cases := []struct {
		name     string
		workflow string
		prompt   string
		secrets  []string
		stream   bool
	}{
		{
			name:     "identity_ssn_json",
			workflow: "personal-cloud",
			prompt:   "Verify applicant SSN 412-34-5678 for Acme Holdings LLC",
			secrets:  []string{"412-34-5678", "Acme Holdings LLC"},
		},
		{
			name:     "health_mrn_icd10_json",
			workflow: "personal-cloud",
			prompt:   "Patient MRN: 99482104 with ICD-10 E11.9",
			secrets:  []string{"99482104", "E11.9"},
		},
		{
			name:     "finance_card_and_iban_json",
			workflow: "accounting-cloud",
			prompt:   "Card 4532-0151-1283-0366 and IBAN DE89370400440532013000",
			secrets:  []string{"4532-0151-1283-0366", "DE89370400440532013000"},
		},
		{
			name:     "accounting_pii_and_env_sse",
			workflow: "accounting-cloud",
			prompt:   "Email jane.real@acme.io with DB_PASSWORD=SuperSecretPassword123! and /Users/alice/.gnupg/secring.gpg",
			secrets:  []string{"jane.real@acme.io", "SuperSecretPassword123!", "/Users/alice/.gnupg/secring.gpg"},
			stream:   true,
		},
	}

	for i, tc := range cases {
		payload := map[string]any{
			"model":    "gpt-5",
			"stream":   tc.stream,
			"messages": []any{map[string]any{"role": "user", "content": tc.prompt}},
		}
		rawBody, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/goose/w/"+tc.workflow+"/openai/v1/chat/completions", bytes.NewReader(rawBody))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Airlock-Session", "det-proof-"+tc.workflow)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: expected 200, got %d (%s)", tc.name, rec.Code, rec.Body.String())
		}

		seenByCloud := cloudSaw[i]
		for _, s := range tc.secrets {
			if strings.Contains(seenByCloud, s) {
				t.Fatalf("%s: raw secret %q leaked to cloud: %q", tc.name, s, seenByCloud)
			}
		}
		if !strings.Contains(seenByCloud, "AIRLOCK_") {
			t.Fatalf("%s: expected AIRLOCK_* placeholder in cloud payload, got %q", tc.name, seenByCloud)
		}

		userGot := rec.Body.String()
		for _, s := range tc.secrets {
			if !strings.Contains(userGot, s) {
				t.Fatalf("%s: expected restored secret %q in user response, got %q", tc.name, s, userGot)
			}
		}
		t.Logf("%s:\n  cloud_saw=%q\n  restored_ok=true", tc.name, seenByCloud)
	}
}

func TestLocalNEREndToEndSanitizationAndRehydration(t *testing.T) {
	nerBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"entities\":[{\"value\":\"Sarah Jenkins\",\"category\":\"person\"},{\"value\":\"742 Evergreen Terrace\",\"category\":\"address\"}]}"}}]}`))
	}))
	defer nerBackend.Close()

	var cloudSaw string
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		msgs, _ := req["messages"].([]any)
		cloudSaw, _ = msgs[0].(map[string]any)["content"].(string)
		w.Header().Set("Content-Type", "application/json")
		resp, _ := json.Marshal(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": cloudSaw}}},
		})
		_, _ = w.Write(resp)
	}))
	defer cloud.Close()

	p := testPolicy(cloud.URL, nerBackend.URL, "")
	p.EnableLocalNER = true
	srv := newTestServerWithPolicy(t, p)

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/goose/w/personal/openai/v1/chat/completions",
		strings.NewReader(`{"model":"gpt-5","messages":[{"role":"user","content":"Mail Sarah Jenkins at 742 Evergreen Terrace"}]}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(cloudSaw, "Sarah Jenkins") || strings.Contains(cloudSaw, "742 Evergreen Terrace") {
		t.Fatalf("CRITICAL: soft PII leaked to cloud: %q", cloudSaw)
	}
	if !strings.Contains(cloudSaw, "AIRLOCK_PERSON_01") || !strings.Contains(cloudSaw, "AIRLOCK_ADDR_01") {
		t.Fatalf("expected typed NER placeholders in cloud payload, got %q", cloudSaw)
	}
	if !strings.Contains(rec.Body.String(), "Sarah Jenkins") || !strings.Contains(rec.Body.String(), "742 Evergreen Terrace") {
		t.Fatalf("expected soft PII restored in user response, got %q", rec.Body.String())
	}
}

func TestAutoModeDiversionAndResponsesTranslation(t *testing.T) {
	cloudHits := 0
	var cloudSaw string
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cloudHits++
		b, _ := io.ReadAll(r.Body)
		cloudSaw = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer cloud.Close()

	localHits := 0
	var localPath, localSaw string
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		localHits++
		localPath = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		localSaw = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"local-ok"}}]}`))
	}))
	defer local.Close()

	srv := newTestServer(t, cloud.URL, local.URL, "")

	// 1. Normal coding + email -> cloud_gated (sanitized, cloudHits=1, localHits=0).
	rec1 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec1, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/goose/w/coding/openai/v1/chat/completions",
		strings.NewReader(`{"model":"gpt-5","messages":[{"role":"user","content":"Email jane.real@acme.io about PR #12"}]}`)))
	if rec1.Code != http.StatusOK || cloudHits != 1 || localHits != 0 || strings.Contains(cloudSaw, "jane.real@acme.io") {
		t.Fatalf("auto cloud branch failed: code=%d cloud=%d local=%d body=%s", rec1.Code, cloudHits, localHits, cloudSaw)
	}

	// 2. SSN in /v1/responses on coding (auto) -> auto-diverts to local & translates to /v1/chat/completions!
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/amuse/w/coding/openai/v1/responses",
		strings.NewReader(`{"model":"gpt-5","input":"Check SSN 412-34-5678"}`)))
	if rec2.Code != http.StatusOK || cloudHits != 1 || localHits != 1 || localPath != "/v1/chat/completions" || !strings.Contains(localSaw, `"messages"`) {
		t.Fatalf("auto local divert + /v1/responses translation failed: code=%d cloud=%d local=%d path=%s saw=%s", rec2.Code, cloudHits, localHits, localPath, localSaw)
	}

	// 3. Live Stripe key on coding (auto) -> still hard-blocks 403!
	rec3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec3, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/goose/w/coding/openai/v1/chat/completions",
		strings.NewReader(`{"model":"gpt-5","messages":[{"role":"user","content":"STRIPE_KEY=sk_live_`+"99a8b7c6d5e4f3a2b1c0d9e8f7"+`"}]}`)))
	if rec3.Code != http.StatusForbidden || cloudHits != 1 || localHits != 1 {
		t.Fatalf("auto secret block failed: code=%d cloud=%d local=%d", rec3.Code, cloudHits, localHits)
	}
}

// TestShadowExcessRedactDivertAndSecretBlock covers the approved split
// end-to-end: encoded/excess non-secret findings redact-and-proceed (cloud)
// or divert (local, where configured); encoded secrets still 403.
func TestShadowExcessRedactDivertAndSecretBlock(t *testing.T) {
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

	localHits := 0
	var lastLocalBody string
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		localHits++
		b, _ := io.ReadAll(r.Body)
		lastLocalBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer local.Close()

	srv := newTestServer(t, cloud.URL, local.URL, "")
	post := func(workflow, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8440/h/goose/w/"+workflow+"/openai/v1/chat/completions", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	msgBody := func(content string) string {
		raw, _ := json.Marshal(map[string]any{
			"model":    "gpt-5",
			"messages": []any{map[string]any{"role": "user", "content": content}},
		})
		return string(raw)
	}

	// 8. coding (auto): plain + percent-encoded email -> 200 from cloud,
	// sanitized: neither the plain nor the encoded form reaches upstream.
	rec := post("coding", msgBody("Reach jane.real@acme.io \u2014 again jane.real%40acme.io end"))
	if rec.Code != http.StatusOK {
		t.Fatalf("encoded pii_contact: expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if cloudHits != 1 || localHits != 0 {
		t.Fatalf("encoded pii_contact: expected cloud=1 local=0, got cloud=%d local=%d", cloudHits, localHits)
	}
	for _, bad := range []string{"jane.real@acme.io", "jane.real%40acme.io", "%40acme.io"} {
		if strings.Contains(lastCloudBody, bad) {
			t.Fatalf("encoded pii_contact: %q leaked to cloud: %s", bad, lastCloudBody)
		}
	}

	// 9. coding (auto): shadow-only (zero-width) SSN -> diverted to local
	// with the original obfuscated string; cloud never sees it.
	zwSSN := "412\u200b-34\u2060-5678"
	rec = post("coding", msgBody("Check SSN "+zwSSN+" please"))
	if rec.Code != http.StatusOK {
		t.Fatalf("shadow SSN: expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if localHits != 1 || cloudHits != 1 {
		t.Fatalf("shadow SSN: expected local=1 cloud=1, got local=%d cloud=%d", localHits, cloudHits)
	}
	if !strings.Contains(lastLocalBody, zwSSN) {
		t.Fatalf("shadow SSN: local backend must receive the original body, got %s", lastLocalBody)
	}

	// 10. coding (auto): percent-encoded secret -> 403, neither upstream hit.
	rec = post("coding", msgBody("100% done key=sk%5Flive%5F"+"99a8b7c6d5e4f3a2b1c0d9e8f7"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("encoded secret: expected 403, got %d (%s)", rec.Code, rec.Body.String())
	}
	if cloudHits != 1 || localHits != 1 {
		t.Fatalf("encoded secret: an upstream was hit (cloud=%d local=%d)", cloudHits, localHits)
	}

	// 11. personal-cloud (cloud_gated, no divert configured): shadow-only
	// SSN -> 200 from cloud, redacted; no plain/zero-width/normalized SSN
	// form reaches upstream.
	rec = post("personal-cloud", msgBody("Check SSN "+zwSSN+" please"))
	if rec.Code != http.StatusOK {
		t.Fatalf("cloud_gated shadow SSN: expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if cloudHits != 2 || localHits != 1 {
		t.Fatalf("cloud_gated shadow SSN: expected cloud=2 local=1, got cloud=%d local=%d", cloudHits, localHits)
	}
	for _, bad := range []string{"412-34-5678", zwSSN, "412\u200b", "5678"} {
		if strings.Contains(lastCloudBody, bad) {
			t.Fatalf("cloud_gated shadow SSN: %q leaked to cloud: %s", bad, lastCloudBody)
		}
	}
}
