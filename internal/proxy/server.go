package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Vibherpunk/airlock/internal/audit"
	"github.com/Vibherpunk/airlock/internal/config"
	"github.com/Vibherpunk/airlock/internal/detector"
	"github.com/Vibherpunk/airlock/internal/schema"
	"github.com/Vibherpunk/airlock/internal/stream"
	"github.com/Vibherpunk/airlock/internal/vault"
)

var geminiKeyShapeRe = regexp.MustCompile(`^AIza[0-9A-Za-z\-_]{35}$`)

// Server is the Airlock fail-closed local HTTP egress gate.
type Server struct {
	mu           sync.RWMutex
	policy       *config.Policy
	policyPath   string
	csrfToken    string
	engine       *detector.Engine
	sessions     *vault.Store
	auditor      *audit.Logger
	cloudClient  *http.Client
	localClient  *http.Client
	authToken    []byte
	localAPIKey  string
	allowedHosts map[string]bool
	sem          chan struct{}
}

// NewServer constructs a hardened Airlock proxy server from a validated Policy.
func NewServer(p *config.Policy, auditor *audit.Logger) (*Server, error) {
	return NewServerWithPath(p, "", auditor)
}

// NewServerWithPath constructs an Airlock proxy server that persists live UI updates to policyPath.
func NewServerWithPath(p *config.Policy, policyPath string, auditor *audit.Logger) (*Server, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	var authTok []byte
	if p.RequireAuth {
		b, err := os.ReadFile(p.AuthTokenFile)
		if err != nil {
			return nil, fmt.Errorf("require_auth enabled but cannot read auth_token_file %s: %w", p.AuthTokenFile, err)
		}
		authTok = bytes.TrimSpace(b)
		if len(authTok) < 16 {
			return nil, fmt.Errorf("auth_token_file must contain at least 16 bytes")
		}
	}
	var localKey string
	if p.Local.APIKeyFile != "" {
		b, err := os.ReadFile(p.Local.APIKeyFile)
		if err != nil {
			return nil, fmt.Errorf("cannot read local.api_key_file %s (fail-closed): %w", p.Local.APIKeyFile, err)
		}
		localKey = strings.TrimSpace(string(b))
	}

	allowedHosts := buildAllowedHosts(p)

	// Pin localTransport to the exact configured local backend host:port AND dial the verified
	// loopback IP directly (eliminates DNS TOCTOU and prevents escape to other loopback ports like :8011).
	localURL, err := url.Parse(p.Local.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse local.base_url: %w", err)
	}
	expectedLocalHost := strings.ToLower(localURL.Hostname())
	expectedLocalPort := localURL.Port()
	if expectedLocalPort == "" {
		if localURL.Scheme == "https" {
			expectedLocalPort = "443"
		} else {
			expectedLocalPort = "80"
		}
	}

	localDialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	localTransport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("invalid local addr %q: %w", addr, err)
			}
			if strings.ToLower(host) != expectedLocalHost || port != expectedLocalPort {
				return nil, fmt.Errorf("local_only invariant: refused dial to %s (only %s:%s allowed)", addr, expectedLocalHost, expectedLocalPort)
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("cannot resolve local host %q", host)
			}
			for _, ip := range ips {
				if !ip.IP.IsLoopback() {
					return nil, fmt.Errorf("local_only invariant violated: %q resolved to non-loopback IP %s", host, ip.IP)
				}
			}
			// Dial the verified loopback IP directly (no second DNS lookup).
			return localDialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
		MaxIdleConns:        32,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}

	cloudTransport := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:        64,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}

	noRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	maxConc := p.MaxConcurrent
	if maxConc <= 0 {
		maxConc = 64
	}

	st := vault.NewStore(p.SessionTTL())
	st.SetFormatPreserving(p.FormatPreservingTokens)
	if p.VaultPersistPath != "" && p.VaultKeyPath != "" {
		if err := st.EnablePersistence(p.VaultPersistPath, p.VaultKeyPath); err != nil {
			return nil, fmt.Errorf("enable vault persistence: %w", err)
		}
	}

	return &Server{
		policy:       p,
		policyPath:   policyPath,
		csrfToken:    generateCSRFToken(),
		engine:       detector.NewEngine(p.CustomEntities, p.SensitivePaths),
		sessions:     st,
		auditor:      auditor,
		cloudClient:  &http.Client{Transport: cloudTransport, Timeout: 0, CheckRedirect: noRedirect},
		localClient:  &http.Client{Transport: localTransport, Timeout: 0, CheckRedirect: noRedirect},
		authToken:    authTok,
		localAPIKey:  localKey,
		allowedHosts: allowedHosts,
		sem:          make(chan struct{}, maxConc),
	}, nil
}

func buildAllowedHosts(p *config.Policy) map[string]bool {
	_, listenPort, _ := net.SplitHostPort(p.ListenAddr)
	allowedHosts := map[string]bool{
		"127.0.0.1": true,
		"localhost": true,
		"[::1]":     true,
		"::1":       true,
	}
	if listenPort != "" {
		allowedHosts["127.0.0.1:"+listenPort] = true
		allowedHosts["localhost:"+listenPort] = true
		allowedHosts["[::1]:"+listenPort] = true
	}
	for _, eh := range p.ExtraHosts {
		eh = strings.ToLower(strings.TrimSpace(eh))
		if eh == "" {
			continue
		}
		allowedHosts[eh] = true
		if listenPort != "" && !strings.Contains(eh, ":") {
			allowedHosts[eh+":"+listenPort] = true
		}
	}
	return allowedHosts
}

func (s *Server) getPolicy() *config.Policy {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.policy
}

func (s *Server) getEngine() *detector.Engine {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.engine
}

func (s *Server) applyPolicy(p *config.Policy) {
	eng := detector.NewEngine(p.CustomEntities, p.SensitivePaths)
	hosts := buildAllowedHosts(p)
	s.mu.Lock()
	s.policy = p
	s.engine = eng
	s.allowedHosts = hosts
	s.mu.Unlock()
}

// Close releases background resources (vault reaper goroutine).
func (s *Server) Close() {
	if s.sessions != nil {
		s.sessions.Close()
	}
}

// Handler returns the http.Handler for the Airlock server.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

type routeInfo struct {
	harness      string
	workflow     string
	workflowPath bool
	provider     string
	upstreamPath string
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	p := s.getPolicy()
	eng := s.getEngine()

	// Bounded concurrency guard against OOM / DoS from concurrent large payloads.
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		writeGateError(w, "openai", http.StatusTooManyRequests, "airlock_overloaded", "Too many concurrent requests")
		return
	}

	// 1. Anti-DNS-rebinding guard (rejects empty or non-allowlisted Host on all routes including /ui).
	if !s.isAllowedHost(r.Host) {
		writeGateError(w, "openai", http.StatusForbidden, "airlock_host_rejected", "Host header rejected (DNS rebinding protection)")
		return
	}

	// 1b. Local control UI (/ui and /ui/api/*) with per-boot CSRF & same-origin checks.
	if r.URL.Path == "/ui" || strings.HasPrefix(r.URL.Path, "/ui/") {
		if p.RequireAuth {
			got := []byte(strings.TrimSpace(r.Header.Get("X-Airlock-Token")))
			if subtle.ConstantTimeCompare(got, s.authToken) != 1 {
				writeGateError(w, "openai", http.StatusUnauthorized, "airlock_auth_required", "Missing or invalid X-Airlock-Token")
				return
			}
		}
		s.handleUI(w, r)
		return
	}

	// Anti-browser-SSRF guard on all LLM proxy and health routes.
	if r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Site") != "" || r.Header.Get("Sec-Fetch-Mode") != "" || r.Header.Get("Sec-Fetch-Dest") != "" || r.Header.Get("Sec-Fetch-User") != "" {
		writeGateError(w, "openai", http.StatusForbidden, "airlock_browser_origin_rejected", "Cross-origin browser requests to Airlock are blocked")
		return
	}

	// 2. Optional mandatory gate auth token (constant-time compare) BEFORE exposing /health metadata.
	if p.RequireAuth {
		got := []byte(strings.TrimSpace(r.Header.Get("X-Airlock-Token")))
		if subtle.ConstantTimeCompare(got, s.authToken) != 1 {
			writeGateError(w, "openai", http.StatusUnauthorized, "airlock_auth_required", "Missing or invalid X-Airlock-Token")
			return
		}
	}

	// 3. Local health endpoint (zero sensitive data exposed).
	if r.Method == http.MethodGet && r.URL.Path == "/health" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":          "ok",
			"enabled":         p.IsEnabled(),
			"active_sessions": s.sessions.ActiveSessions(),
		})
		return
	}

	// 4. Strictly validate raw path & parse route (fail closed on traversal, //, ?, #, %2f, %2e).
	rt, routeErr := s.parseRouteStrict(p, r)
	if routeErr != nil {
		s.logEvent(p, rt, "", "block", http.StatusBadRequest, nil, nil, nil, routeErr.Error(), start)
		writeGateError(w, "openai", http.StatusBadRequest, "airlock_invalid_route", routeErr.Error())
		return
	}

	// 5. Read & bound request body + strict multi-header Content-Encoding enforcement (fail-closed!).
	rawBody, errStatus, errCode, errMsg := s.readAndDecodeBody(p, r)
	if errStatus != 0 {
		s.logEvent(p, rt, "", "block", errStatus, nil, nil, nil, errMsg, start)
		writeGateError(w, rt.provider, errStatus, errCode, errMsg)
		return
	}

	// 5b. Gate paused (passthrough): forward directly without blocking/redaction/local-diversion.
	if !p.IsEnabled() {
		s.handlePassthrough(w, r, p, rt, rawBody, start)
		return
	}

	wf, ok := p.Workflows[rt.workflow]
	if !ok {
		s.logEvent(p, rt, "", "block", http.StatusForbidden, nil, nil, nil, "unknown workflow", start)
		writeGateError(w, rt.provider, http.StatusForbidden, "airlock_unknown_workflow", fmt.Sprintf("Unknown workflow %q (fail-closed)", rt.workflow))
		return
	}

	// 6. LOCAL_ONLY MODE: force strictly to loopback local backend, never touch cloud!
	if wf.Mode == config.ModeLocalOnly || rt.provider == "local" {
		if p.IsProviderDisabled("local") {
			s.logEvent(p, rt, string(wf.Mode), "block", http.StatusForbidden, nil, nil, nil, "provider disabled", start)
			writeGateError(w, "openai", http.StatusForbidden, "airlock_provider_disabled", "Blocked by Airlock: provider \"local\" is disabled")
			return
		}
		s.handleLocalOnly(w, r, p, eng, rt, wf, rawBody, start)
		return
	}

	// 6b. Check if target cloud provider is disabled via policy/UI.
	if p.IsProviderDisabled(rt.provider) {
		s.logEvent(p, rt, string(wf.Mode), "block", http.StatusForbidden, nil, nil, nil, "provider disabled", start)
		writeGateError(w, rt.provider, http.StatusForbidden, "airlock_provider_disabled", fmt.Sprintf("Blocked by Airlock: provider %q is disabled", rt.provider))
		return
	}

	// 7. AUTO / CLOUD_GATED / BLOCK_ONLY MODE: scan URL path, strict query string, and outbound headers first!
	blockSet := toSet(wf.BlockCategories)
	redactSet := toSet(wf.RedactCategories)
	divertSet := map[string]bool{}
	if wf.Mode == config.ModeAuto {
		if len(wf.LocalDivertCategories) > 0 {
			divertSet = toSet(wf.LocalDivertCategories)
		} else {
			divertSet = toSet(config.DefaultAutoDivertCategories())
		}
	}
	if wf.Mode == config.ModeBlockOnly {
		for k := range redactSet {
			blockSet[k] = true
		}
		redactSet = nil
	}

	// Scan upstream path segments for sensitive data (prevents path exfiltration).
	if pathHits := filterFindings(eng.Scan(rt.upstreamPath), blockSet, redactSet); len(pathHits) > 0 {
		rc, cc := tallyFindings(pathHits)
		s.logEvent(p, rt, string(wf.Mode), "block", http.StatusForbidden, rc, cc, nil, "sensitive data in URL path", start)
		writeGateError(w, rt.provider, http.StatusForbidden, "airlock_path_blocked", "Blocked: sensitive data detected in URL path")
		return
	}

	// Strictly parse & scan RawQuery (fail closed on malformed % escapes or semicolons!).
	if r.URL.RawQuery != "" {
		if qHits, qErr := s.scanQueryStrict(eng, r.URL.RawQuery, rt.provider, blockSet, redactSet); qErr != nil {
			s.logEvent(p, rt, string(wf.Mode), "block", http.StatusBadRequest, nil, nil, nil, "malformed query string", start)
			writeGateError(w, rt.provider, http.StatusBadRequest, "airlock_invalid_query", "Blocked (fail-closed): malformed URL query string")
			return
		} else if len(qHits) > 0 {
			rc, cc := tallyFindings(qHits)
			s.logEvent(p, rt, string(wf.Mode), "block", http.StatusForbidden, rc, cc, nil, "sensitive data in URL query", start)
			writeGateError(w, rt.provider, http.StatusForbidden, "airlock_query_blocked", "Blocked: sensitive data detected in URL query parameters")
			return
		}
	}

	// Scan non-auth outbound headers that will be copied to cloud.
	if hdrHits := s.scanOutboundHeaders(eng, r.Header, blockSet, redactSet); len(hdrHits) > 0 {
		rc, cc := tallyFindings(hdrHits)
		s.logEvent(p, rt, string(wf.Mode), "block", http.StatusForbidden, rc, cc, nil, "sensitive data in outbound headers", start)
		writeGateError(w, rt.provider, http.StatusForbidden, "airlock_header_blocked", "Blocked: sensitive data detected in outbound HTTP header")
		return
	}

	upstreamBase, ok := p.Upstreams[rt.provider]
	if !ok {
		s.logEvent(p, rt, string(wf.Mode), "block", http.StatusForbidden, nil, nil, nil, "unknown upstream provider", start)
		writeGateError(w, rt.provider, http.StatusForbidden, "airlock_unknown_provider", fmt.Sprintf("Unknown upstream provider %q (fail-closed)", rt.provider))
		return
	}

	sessID := s.sessionID(r, rt, rawBody)
	var sess *vault.Session
	if (wf.Mode == config.ModeCloudGated || wf.Mode == config.ModeAuto) && len(redactSet) > 0 {
		sess = s.sessions.Get(sessID)
	}

	outboundBody := rawBody
	var walkRes *schema.WalkResult
	if len(rawBody) > 0 {
		reqEng := eng
		if p.EnableLocalNER && (wf.Mode == config.ModeCloudGated || wf.Mode == config.ModeAuto) {
			nerCtx, cancel := context.WithTimeout(r.Context(), 2500*time.Millisecond)
			ner := detector.NewLocalNER(p.Local.BaseURL, p.Local.DefaultModel, s.localAPIKey, s.localClient)
			nerHits := ner.Extract(nerCtx, string(rawBody))
			cancel()
			if len(nerHits) > 0 {
				merged := make([]config.CustomEntity, 0, len(p.CustomEntities)+len(nerHits))
				merged = append(merged, p.CustomEntities...)
				for _, nh := range nerHits {
					merged = append(merged, config.CustomEntity{
						Value:    nh.Value,
						Category: nh.Category,
						Action:   "redact",
					})
				}
				reqEng = detector.NewEngine(merged, p.SensitivePaths)
			}
		}
		opts := schema.Options{
			BlockSet:         blockSet,
			RedactSet:        redactSet,
			DivertSet:        divertSet,
			DivertMultimodal: wf.Mode == config.ModeAuto && !wf.AllowMultimodal,
			// cloud_gated + allow_multimodal=false strips attachment
			// parts to a text placeholder instead of hard-403ing the
			// whole session; auto still diverts multimodal to local,
			// block_only still blocks.
			StripMultimodal: wf.Mode == config.ModeCloudGated && !wf.AllowMultimodal,
			Session:         sess,
		}
		sanitized, res, err := schema.InspectAndSanitize(rawBody, reqEng, opts)
		if err != nil {
			s.logEvent(p, rt, string(wf.Mode), "block", http.StatusBadRequest, nil, nil, nil, "fail-closed: invalid JSON body", start)
			writeGateError(w, rt.provider, http.StatusBadRequest, "airlock_invalid_json", "Blocked (fail-closed): cloud-bound inference body must be strict valid JSON without duplicate keys")
			return
		}
		walkRes = res

		if len(res.BlockFindings) > 0 {
			ruleCounts, catCounts := tallyFindings(res.BlockFindings)
			for k, v := range res.BlockContexts {
				ruleCounts["blockctx_"+k] += v
			}
			mergeUnknownVocabCounts(ruleCounts, res)
			s.logEvent(p, rt, string(wf.Mode), "block", http.StatusForbidden, ruleCounts, catCounts, nil, "sensitive content blocked", start)
			writeGateError(w, rt.provider, http.StatusForbidden, "airlock_egress_blocked",
				fmt.Sprintf("Blocked by Airlock [%s/%s]: detected %s (%s). Keep credentials in env vars; route health/identity/finance/accounting workflows to local_only.",
					rt.harness, rt.workflow, strings.Join(sortedKeys(catCounts), ", "), strings.Join(sortedKeys(ruleCounts), ", ")))
			return
		}

		if wf.Mode == config.ModeAuto {
			shouldDivert := res.HasMultimodal && !wf.AllowMultimodal
			if !shouldDivert {
				for cat := range res.RedactedCategories {
					if divertSet[cat] {
						shouldDivert = true
						break
					}
				}
			}
			if !shouldDivert {
				// Shadow findings in divert categories: the walker could not
				// redact them (no span), so it recorded a divert signal
				// instead of blocking. Re-check against this handler's own
				// divertSet so the proxy stays the policy authority.
				for cat := range res.DivertCategories {
					if divertSet[cat] {
						shouldDivert = true
						break
					}
				}
			}
			if !shouldDivert && p.EnableSystem1Router {
				rCtx, rCancel := context.WithTimeout(r.Context(), 1500*time.Millisecond)
				router := detector.NewSystem1Router(p.Local.BaseURL, p.Local.DefaultModel, s.localAPIKey, s.localClient)
				shouldDivert = router.ShouldRouteLocal(rCtx, string(rawBody))
				rCancel()
			}
			if shouldDivert {
				if p.IsProviderDisabled("local") {
					s.logEvent(p, rt, string(wf.Mode), "block", http.StatusForbidden, nil, nil, nil, "auto-divert target local is disabled", start)
					writeGateError(w, "openai", http.StatusForbidden, "airlock_provider_disabled", "Blocked by Airlock: auto-divert target \"local\" is disabled")
					return
				}
				s.handleLocalOnly(w, r, p, eng, rt, wf, rawBody, start)
				return
			}
		}

		// Forward multimodal only when stripping actually removed
		// every attachment (cloud_gated strip mode). block_only and
		// any unstripped marker still fail closed.
		stripMode := wf.Mode == config.ModeCloudGated && !wf.AllowMultimodal
		if res.HasMultimodal && !wf.AllowMultimodal &&
			!(stripMode && res.StrippedMultimodal > 0 && res.UnstrippedMultimodal == 0) {
			blockRules := unknownVocabCounts(res)
			if blockRules == nil {
				blockRules = make(map[string]int)
			}
			blockRules["multimodal_stripped"] = res.StrippedMultimodal
			blockRules["multimodal_unstripped"] = res.UnstrippedMultimodal
			s.logEvent(p, rt, string(wf.Mode), "block", http.StatusForbidden, blockRules, nil, res.MultimodalKinds, "multimodal payload blocked on cloud route (unstrippable)", start)
			writeGateError(w, rt.provider, http.StatusForbidden, "airlock_multimodal_blocked",
				fmt.Sprintf("Blocked by Airlock: multimodal attachments (%s) are not allowed on cloud workflow %q; use a local_only workflow (local oMLX supports vision)", strings.Join(res.MultimodalKinds, ", "), rt.workflow))
			return
		}

		outboundBody = sanitized
		if r.Method == http.MethodPost && (p.CloudModelOverride != "" || p.ReasoningEffort != "") {
			if patched, ok := applyCloudOverrides(outboundBody, rt.provider, rt.upstreamPath, p.CloudModelOverride, p.ReasoningEffort); ok {
				outboundBody = patched
			}
		}
	}

	// 8. Build upstream request structurally (no url.Parse string concatenation injection).
	outURL, err := buildTargetURLStruct(upstreamBase, rt.upstreamPath, r.URL.RawQuery)
	if err != nil {
		s.logEvent(p, rt, string(wf.Mode), "error", http.StatusBadRequest, nil, nil, nil, "invalid upstream URL", start)
		writeGateError(w, rt.provider, http.StatusBadRequest, "airlock_invalid_url", "Failed to construct upstream URL")
		return
	}
	resp, err := doUpstream(r.Context(), s.cloudClient, r.Method == http.MethodPost && inferencePath(rt.upstreamPath), func() (*http.Request, error) {
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, outURL.String(), bytes.NewReader(outboundBody))
		if err != nil {
			return nil, err
		}
		copyAllowedHeaders(outReq.Header, r.Header)
		outReq.Header.Del("Accept-Encoding")
		return outReq, nil
	})
	if err != nil {
		if r.Context().Err() != nil {
			s.logEvent(p, rt, string(wf.Mode), "error", 499, nil, nil, nil, "client disconnected", start)
			return
		}
		s.logEvent(p, rt, string(wf.Mode), "error", http.StatusBadGateway, nil, nil, nil, "upstream unreachable", start)
		writeGateError(w, rt.provider, http.StatusBadGateway, "airlock_upstream_unreachable", "Upstream provider unreachable")
		return
	}
	defer resp.Body.Close()

	finalStatus, streamErr := s.writeUpstreamResponse(p, w, resp, sess, rt.upstreamPath)
	action := "allow"
	var ruleCounts map[string]int
	if walkRes != nil && walkRes.RedactedCount > 0 {
		action = "redact_forward"
		ruleCounts = make(map[string]int, len(walkRes.RedactedRules))
		for k, v := range walkRes.RedactedRules {
			ruleCounts[k] = v
		}
	}
	var mmKinds []string
	if walkRes != nil && walkRes.StrippedMultimodal > 0 {
		action = "redact_forward"
		if ruleCounts == nil {
			ruleCounts = make(map[string]int)
		}
		ruleCounts["multimodal_stripped"] = walkRes.StrippedMultimodal
		mmKinds = walkRes.MultimodalKinds
	}
	if walkRes != nil && len(walkRes.UnknownVocabPassed) > 0 {
		if ruleCounts == nil {
			ruleCounts = make(map[string]int)
		}
		mergeUnknownVocabCounts(ruleCounts, walkRes)
	}
	reason := streamErrorReason(r.Context(), finalStatus, streamErr)
	if streamErr != nil || reason != "" {
		action = "error"
	}
	s.logEvent(p, rt, string(wf.Mode), action, finalStatus, ruleCounts, nil, mmKinds, reason, start)
	if streamErr != nil && errors.Is(streamErr, errAbortStream) {
		panic(http.ErrAbortHandler)
	}
}

// upstreamRetryableStatus reports whether an upstream status is a transient
// provider failure worth one more attempt before anything reaches the client.
// Auth failures (401/403) are never retried: a stale key stays stale.
func upstreamRetryableStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// inferencePath reports whether retrying a POST is safe: generation requests
// have no client-visible side effect until a response is emitted, and Airlock
// retries only before the first response byte is written.
func inferencePath(path string) bool {
	return strings.HasSuffix(path, "/chat/completions") ||
		path == "/v1/responses" ||
		path == "/v1/messages" ||
		strings.HasSuffix(path, ":generateContent") ||
		strings.HasSuffix(path, ":streamGenerateContent")
}

func preWriteTransportError(err error) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	return strings.Contains(err.Error(), "connection refused")
}

// doUpstream performs the upstream request, retrying transient failures
// (transport error, 429/5xx) up to 3 attempts total with short backoff.
// It never retries after the client disconnects, and never retries auth
// failures. makeReq must build a fresh request per attempt.
func doUpstream(ctx context.Context, client *http.Client, retry bool, makeReq func() (*http.Request, error)) (*http.Response, error) {
	attempts := 1
	if retry {
		attempts = 3
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(attempt) * 750 * time.Millisecond
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff):
			}
		}
		req, err := makeReq()
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil || !preWriteTransportError(err) {
				return nil, err
			}
			continue
		}
		if attempt < attempts-1 && upstreamRetryableStatus(resp.StatusCode) {
			if ra := resp.Header.Get("Retry-After"); ra != "" {
				if secs, perr := time.ParseDuration(ra + "s"); perr == nil && secs > 0 {
					if secs > 10*time.Second {
						secs = 10 * time.Second
					}
					select {
					case <-ctx.Done():
						resp.Body.Close()
						return nil, ctx.Err()
					case <-time.After(secs):
					}
				}
			}
			drainTimer := time.AfterFunc(2*time.Second, func() { resp.Body.Close() })
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
			drainTimer.Stop()
			resp.Body.Close()
			continue
		}
		return resp, nil
	}
	return nil, lastErr
}

// streamErrorReason classifies a response-stream failure for the audit log
// without recording error text (which can carry upstream detail).
func streamErrorReason(ctx context.Context, status int, err error) string {
	if err != nil {
		if errors.Is(err, stream.ErrTruncatedStream) && ctx.Err() == nil {
			return "upstream stream truncated"
		}
		if ctx.Err() != nil {
			return "client disconnected"
		}
		if errors.Is(err, stream.ErrTruncatedStream) {
			return "upstream stream truncated"
		}
		return "upstream response error"
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return "upstream auth rejected (stale key?)"
	}
	return ""
}

func (s *Server) handlePassthrough(w http.ResponseWriter, r *http.Request, p *config.Policy, rt routeInfo, rawBody []byte, start time.Time) {
	upstreamBase, ok := p.Upstreams[rt.provider]
	if !ok {
		s.logEvent(p, rt, "passthrough", "block", http.StatusForbidden, nil, nil, nil, "unknown upstream provider", start)
		writeGateError(w, rt.provider, http.StatusForbidden, "airlock_unknown_provider", fmt.Sprintf("Unknown upstream provider %q", rt.provider))
		return
	}
	outURL, err := buildTargetURLStruct(upstreamBase, rt.upstreamPath, r.URL.RawQuery)
	if err != nil {
		s.logEvent(p, rt, "passthrough", "error", http.StatusBadRequest, nil, nil, nil, "invalid upstream URL", start)
		writeGateError(w, rt.provider, http.StatusBadRequest, "airlock_invalid_url", "Failed to construct upstream URL")
		return
	}
	client := s.cloudClient
	if rt.provider == "local" {
		client = s.localClient
	}
	resp, err := doUpstream(r.Context(), client, r.Method == http.MethodPost && inferencePath(rt.upstreamPath), func() (*http.Request, error) {
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, outURL.String(), bytes.NewReader(rawBody))
		if err != nil {
			return nil, err
		}
		if rt.provider == "local" {
			outReq.Header.Set("Content-Type", "application/json")
			if accept := r.Header.Get("Accept"); accept != "" {
				outReq.Header.Set("Accept", accept)
			}
			if s.localAPIKey != "" {
				outReq.Header.Set("Authorization", "Bearer "+s.localAPIKey)
			}
		} else {
			copyAllowedHeaders(outReq.Header, r.Header)
			outReq.Header.Del("Accept-Encoding")
		}
		return outReq, nil
	})
	if err != nil {
		if r.Context().Err() != nil {
			s.logEvent(p, rt, "passthrough", "error", 499, nil, nil, nil, "client disconnected", start)
			return
		}
		s.logEvent(p, rt, "passthrough", "error", http.StatusBadGateway, nil, nil, nil, "upstream unreachable", start)
		writeGateError(w, rt.provider, http.StatusBadGateway, "airlock_upstream_unreachable", "Upstream provider unreachable")
		return
	}
	defer resp.Body.Close()

	finalStatus, streamErr := s.writeUpstreamResponse(p, w, resp, nil, rt.upstreamPath)
	action := "passthrough"
	reason := "airlock paused"
	if streamErr != nil {
		action = "error"
		reason = streamErrorReason(r.Context(), finalStatus, streamErr)
	} else if r401 := streamErrorReason(r.Context(), finalStatus, nil); r401 != "" {
		reason = r401
	}
	s.logEvent(p, rt, "passthrough", action, finalStatus, nil, nil, nil, reason, start)
	if streamErr != nil && errors.Is(streamErr, errAbortStream) {
		panic(http.ErrAbortHandler)
	}
}

func (s *Server) handleLocalOnly(w http.ResponseWriter, r *http.Request, p *config.Policy, eng *detector.Engine, rt routeInfo, wf config.WorkflowPolicy, rawBody []byte, start time.Time) {
	// Reject incompatible Anthropic/Gemini protocols cleanly instead of forwarding to oMLX for a 404.
	if strings.HasPrefix(rt.upstreamPath, "/v1/messages") ||
		strings.HasPrefix(rt.upstreamPath, "/v1beta") {
		s.logEvent(p, rt, string(wf.Mode), "block", http.StatusForbidden, nil, nil, nil, "protocol incompatible with local_only chat-completions backend", start)
		writeGateError(w, rt.provider, http.StatusForbidden, "airlock_local_protocol_mismatch",
			fmt.Sprintf("Blocked by Airlock: workflow %q is local_only and cannot route %s to cloud (and local oMLX serves OpenAI /v1/chat/completions, not %s). Point this workflow at an OpenAI Chat Completions provider or /w/%s/local/v1.",
				rt.workflow, rt.upstreamPath, rt.upstreamPath, rt.workflow))
		return
	}

	localPath := rt.upstreamPath
	if strings.HasPrefix(localPath, "/api/v1/") {
		localPath = strings.TrimPrefix(localPath, "/api")
	} else if localPath == "/api/v1" {
		localPath = "/v1"
	}

	outboundBody := rawBody
	translatedResponses := false
	if strings.HasPrefix(localPath, "/v1/responses") && len(rawBody) > 0 {
		if translated, ok := translateResponsesToChatCompletions(rawBody); ok {
			outboundBody = translated
			localPath = "/v1/chat/completions"
			translatedResponses = true
		}
	}

	if len(outboundBody) > 0 {
		// Build block set for local_only: always enforce BlockSecretsOnLocal;
		// local_only workflows allow local processing of health/finance/identity/personal while blocking live secrets.
		blockCats := map[string]bool{}
		if wf.BlockSecretsOnLocal {
			blockCats[detector.CatSecret] = true
		}
		if len(blockCats) > 0 {
			_, res, err := schema.InspectAndSanitize(outboundBody, eng, schema.Options{BlockSet: blockCats})
			if err != nil {
				s.logEvent(p, rt, string(wf.Mode), "block", http.StatusBadRequest, nil, nil, nil, "invalid JSON on local_only", start)
				writeGateError(w, "openai", http.StatusBadRequest, "airlock_invalid_json", "Blocked: request body must be strict valid JSON")
				return
			}
			if len(res.BlockFindings) > 0 {
				ruleCounts, catCounts := tallyFindings(res.BlockFindings)
				s.logEvent(p, rt, string(wf.Mode), "block", http.StatusForbidden, ruleCounts, catCounts, nil, "secret blocked on local_only route", start)
				writeGateError(w, "openai", http.StatusForbidden, "airlock_secret_blocked",
					fmt.Sprintf("Blocked by Airlock [%s/%s]: live credential detected (%s). Keep credentials in environment variables, not prompts.",
						rt.harness, rt.workflow, strings.Join(sortedKeys(ruleCounts), ", ")))
				return
			}
		}

		if rt.provider != "local" || wf.LocalModelOverride != "" {
			localModel := wf.LocalModelOverride
			if localModel == "" {
				localModel = p.Local.DefaultModel
			}
			if localModel != "" {
				if rewritten, ok := rewriteModelField(outboundBody, localModel); ok {
					outboundBody = rewritten
				}
			}
		}
	}

	outURL, err := buildTargetURLStruct(p.Local.BaseURL, localPath, "")
	if err != nil {
		s.logEvent(p, rt, string(wf.Mode), "error", http.StatusBadRequest, nil, nil, nil, "invalid local URL", start)
		writeGateError(w, "openai", http.StatusBadRequest, "airlock_invalid_url", "Failed to build local URL")
		return
	}
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, outURL.String(), bytes.NewReader(outboundBody))
	if err != nil {
		s.logEvent(p, rt, string(wf.Mode), "error", http.StatusInternalServerError, nil, nil, nil, "local request build error", start)
		writeGateError(w, "openai", http.StatusInternalServerError, "airlock_local_request_error", "Failed to build local backend request")
		return
	}
	// Strip cloud provider API keys so they are never forwarded to the local server!
	outReq.Header.Set("Content-Type", "application/json")
	if accept := r.Header.Get("Accept"); accept != "" {
		outReq.Header.Set("Accept", accept)
	}
	if s.localAPIKey != "" {
		outReq.Header.Set("Authorization", "Bearer "+s.localAPIKey)
	}

	resp, err := s.localClient.Do(outReq)
	if err != nil {
		s.logEvent(p, rt, string(wf.Mode), "block", http.StatusServiceUnavailable, nil, nil, nil, "local_only backend unreachable (fail-closed)", start)
		writeGateError(w, "openai", http.StatusServiceUnavailable, "airlock_local_unavailable",
			fmt.Sprintf("Airlock fail-closed: workflow %q requires local inference (%s), which is unreachable. Will NOT fall back to cloud.", rt.workflow, p.Local.BaseURL))
		return
	}
	defer resp.Body.Close()

	var finalStatus int
	var streamErr error
	if translatedResponses && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		finalStatus, streamErr = writeResponsesFromChat(w, resp)
	} else {
		finalStatus, streamErr = s.writeUpstreamResponse(p, w, resp, nil, rt.upstreamPath)
	}
	localAction, localReason := "local_route", "routed to loopback local backend"
	if streamErr != nil {
		localAction = "error"
		localReason = streamErrorReason(r.Context(), finalStatus, streamErr)
	}
	s.logEvent(p, rt, string(wf.Mode), localAction, finalStatus, nil, nil, nil, localReason, start)
	if streamErr != nil && errors.Is(streamErr, errAbortStream) {
		panic(http.ErrAbortHandler)
	}
}

var errAbortStream = errors.New("abort incomplete stream")

var hopByHopHeaders = map[string]bool{
	"connection":          true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
}

func (s *Server) writeUpstreamResponse(p *config.Policy, w http.ResponseWriter, resp *http.Response, sess *vault.Session, upstreamPath string) (int, error) {
	// Collect dynamic Connection-nominated hop-by-hop headers.
	extraHop := map[string]bool{}
	for _, c := range resp.Header.Values("Connection") {
		for _, tok := range strings.Split(c, ",") {
			if t := strings.ToLower(strings.TrimSpace(tok)); t != "" {
				extraHop[t] = true
			}
		}
	}

	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		if hopByHopHeaders[lk] || extraHop[lk] || lk == "content-length" {
			continue
		}
		// Only strip Content-Encoding if Go's transport actually decompressed it.
		if lk == "content-encoding" && (resp.Uncompressed || strings.EqualFold(resp.Header.Get("Content-Encoding"), "identity")) {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}

	isSSE := strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
	if isSSE {
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(resp.StatusCode)
		flusher, _ := w.(http.Flusher)
		var flushFn func()
		if flusher != nil {
			flushFn = flusher.Flush
		}
		if err := stream.RehydrateSSEChecked(w, resp.Body, sess, flushFn, inferencePath(upstreamPath) && resp.StatusCode >= 200 && resp.StatusCode < 300); err != nil {
			return resp.StatusCode, fmt.Errorf("%w: %w", errAbortStream, err)
		}
		return resp.StatusCode, nil
	}

	maxResp := p.MaxBodyBytes * 2
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResp+1))
	if err != nil {
		writeGateError(w, "openai", http.StatusBadGateway, "airlock_upstream_read_error", "Failed to read upstream response")
		return http.StatusBadGateway, err
	}
	if int64(len(body)) > maxResp {
		writeGateError(w, "openai", http.StatusBadGateway, "airlock_response_too_large", "Upstream response exceeded Airlock size cap (fail-closed)")
		return http.StatusBadGateway, errors.New("response too large")
	}

	if sess != nil && sess.HasTokens() && strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "application/json") {
		rehydrated, err := schema.RehydrateJSON(body, sess)
		if err != nil {
			if bytes.Contains(body, []byte(vault.TokenPrefix)) {
				writeGateError(w, "openai", http.StatusBadGateway, "airlock_rehydrate_error", "Failed to safely rehydrate upstream JSON response")
				return http.StatusBadGateway, err
			}
		} else {
			body = rehydrated
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
	return resp.StatusCode, nil
}

func (s *Server) parseRouteStrict(p *config.Policy, r *http.Request) (routeInfo, error) {
	rawPath := r.URL.RawPath
	if rawPath == "" {
		rawPath = r.URL.Path
	}
	lowerRaw := strings.ToLower(rawPath)
	// Reject traversal, double-slashes, query/fragment smuggling (%3f / ? / #), backslashes, and encoded slashes/dots fail-closed.
	if strings.Contains(rawPath, "//") ||
		strings.Contains(r.URL.Path, "//") ||
		strings.Contains(r.URL.Path, "?") ||
		strings.Contains(r.URL.Path, "#") ||
		strings.Contains(r.URL.Path, "\\") ||
		strings.Contains(lowerRaw, "%2f") ||
		strings.Contains(lowerRaw, "%2e") ||
		strings.Contains(lowerRaw, "%5c") ||
		strings.Contains(lowerRaw, "%3f") ||
		strings.Contains(lowerRaw, "%23") {
		return routeInfo{}, errors.New("malformed or ambiguous request path rejected (fail-closed)")
	}
	for _, seg := range strings.Split(r.URL.Path, "/") {
		if seg == "." || seg == ".." {
			return routeInfo{}, errors.New("path traversal segment rejected (fail-closed)")
		}
	}

	rt := routeInfo{
		harness:  strings.ToLower(strings.TrimSpace(r.Header.Get("X-Airlock-Harness"))),
		workflow: strings.ToLower(strings.TrimSpace(r.Header.Get("X-Airlock-Workflow"))),
	}
	path := r.URL.Path

	// Parse optional /h/<harness> prefix.
	if strings.HasPrefix(path, "/h/") {
		rest := strings.TrimPrefix(path, "/h/")
		h, after, hasSlash := strings.Cut(rest, "/")
		if h == "" {
			return rt, errors.New("empty harness segment in /h/ prefix")
		}
		rt.harness = strings.ToLower(h)
		if hasSlash {
			path = "/" + after
		} else {
			path = "/"
		}
	}

	// Parse optional /w/<workflow> prefix (takes strict precedence over X-Airlock-Workflow header).
	if strings.HasPrefix(path, "/w/") {
		rest := strings.TrimPrefix(path, "/w/")
		wf, after, hasSlash := strings.Cut(rest, "/")
		if wf == "" {
			return rt, errors.New("empty workflow segment in /w/ prefix")
		}
		rt.workflow = strings.ToLower(wf)
		rt.workflowPath = true
		if hasSlash {
			path = "/" + after
		} else {
			path = "/"
		}
	}

	// Reject out-of-order /h/ or /w/ segments so /w/health/h/goose/... never silently degrades.
	if strings.HasPrefix(path, "/h/") || strings.HasPrefix(path, "/w/") {
		return rt, errors.New("misordered /h/ and /w/ route prefixes (expected /h/<harness>/w/<workflow>/...)")
	}

	if rt.harness == "" {
		rt.harness = "generic"
	}
	if rt.workflow == "" {
		rt.workflow = p.DefaultWorkflow
	}

	trimmed := strings.TrimPrefix(path, "/")
	seg, rest, hasSlash := strings.Cut(trimmed, "/")
	if _, ok := p.Upstreams[seg]; ok {
		rt.provider = seg
		if hasSlash {
			rt.upstreamPath = "/" + rest
		} else {
			rt.upstreamPath = "/"
		}
		return rt, nil
	}

	rt.upstreamPath = path
	switch {
	case strings.HasPrefix(path, "/v1/messages"):
		rt.provider = "anthropic"
	case strings.HasPrefix(path, "/v1beta/"):
		rt.provider = "gemini"
	case strings.HasPrefix(path, "/api/v1/"):
		rt.provider = "openrouter"
	default:
		rt.provider = "openai"
	}
	return rt, nil
}

func (s *Server) readAndDecodeBody(p *config.Policy, r *http.Request) ([]byte, int, string, string) {
	if r.Body == nil {
		return nil, 0, "", ""
	}
	limited := io.LimitReader(r.Body, p.MaxBodyBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, http.StatusBadRequest, "airlock_read_error", "Failed to read request body"
	}
	if int64(len(raw)) > p.MaxBodyBytes {
		return nil, http.StatusRequestEntityTooLarge, "airlock_body_too_large",
			fmt.Sprintf("Blocked (fail-closed): request body exceeds max_body_bytes (%d)", p.MaxBodyBytes)
	}
	if len(raw) == 0 {
		return raw, 0, "", ""
	}

	// Inspect ALL Content-Encoding headers and comma-separated tokens (no multi-header differential).
	var encodings []string
	for _, hv := range r.Header.Values("Content-Encoding") {
		for _, tok := range strings.Split(hv, ",") {
			if t := strings.ToLower(strings.TrimSpace(tok)); t != "" {
				encodings = append(encodings, t)
			}
		}
	}
	if len(encodings) == 0 || (len(encodings) == 1 && encodings[0] == "identity") {
		return raw, 0, "", ""
	}
	if len(encodings) == 1 && encodings[0] == "gzip" {
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, http.StatusBadRequest, "airlock_invalid_gzip", "Blocked (fail-closed): malformed gzip request body"
		}
		defer gr.Close()
		decompressed, err := io.ReadAll(io.LimitReader(gr, p.MaxBodyBytes+1))
		if err != nil {
			return nil, http.StatusBadRequest, "airlock_invalid_gzip", "Blocked (fail-closed): failed to decompress gzip body"
		}
		if int64(len(decompressed)) > p.MaxBodyBytes {
			return nil, http.StatusRequestEntityTooLarge, "airlock_body_too_large", "Blocked (fail-closed): decompressed gzip body exceeds max_body_bytes"
		}
		return decompressed, 0, "", ""
	}
	return nil, http.StatusUnsupportedMediaType, "airlock_unsupported_encoding",
		fmt.Sprintf("Blocked (fail-closed): unsupported Content-Encoding %q", strings.Join(encodings, ","))
}

func (s *Server) scanQueryStrict(eng *detector.Engine, rawQuery, provider string, blockSet, redactSet map[string]bool) ([]detector.Finding, error) {
	if strings.Contains(rawQuery, ";") {
		return nil, errors.New("semicolon query separator rejected")
	}
	vals, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, err
	}
	var hits []detector.Finding
	for k, list := range vals {
		for _, v := range list {
			// Only exempt Gemini's ?key= parameter when value strictly matches a Google API key shape.
			if provider == "gemini" && strings.EqualFold(k, "key") && geminiKeyShapeRe.MatchString(v) {
				continue
			}
			hits = append(hits, filterFindings(eng.Scan(k+"="+v), blockSet, redactSet)...)
		}
	}
	return hits, nil
}

func (s *Server) scanOutboundHeaders(eng *detector.Engine, h http.Header, blockSet, redactSet map[string]bool) []detector.Finding {
	var hits []detector.Finding
	for k, vals := range h {
		lk := strings.ToLower(k)
		if !allowedOutboundHeaders[lk] {
			continue
		}
		// Skip provider auth headers themselves (they legitimately carry the provider's API key).
		if lk == "authorization" || lk == "x-api-key" || lk == "x-goog-api-key" {
			continue
		}
		for _, v := range vals {
			for _, f := range eng.Scan(k + ": " + v) {
				if blockSet[f.Category] || redactSet[f.Category] {
					hits = append(hits, f)
				}
			}
		}
	}
	return hits
}

func filterFindings(all []detector.Finding, blockSet, redactSet map[string]bool) []detector.Finding {
	var out []detector.Finding
	for _, f := range all {
		if blockSet[f.Category] || redactSet[f.Category] {
			out = append(out, f)
		}
	}
	return out
}

func (s *Server) sessionID(r *http.Request, rt routeInfo, rawBody []byte) string {
	auth := r.Header.Get("Authorization")
	if auth == "" {
		auth = r.Header.Get("x-api-key")
	}
	if auth == "" {
		auth = r.Header.Get("x-goog-api-key")
	}
	if auth == "" && rt.provider == "gemini" {
		auth = r.URL.Query().Get("key")
	}
	authHash := sha256.Sum256([]byte(auth))
	authTag := hex.EncodeToString(authHash[:8])

	if explicit := strings.TrimSpace(r.Header.Get("X-Airlock-Session")); explicit != "" {
		// Bind explicit session ID to authHash + provider so another caller cannot hijack sessions.
		return fmt.Sprintf("%s:%s:%s:%s:%s", rt.harness, rt.workflow, rt.provider, authTag, explicit)
	}

	// Derive stable per-conversation fingerprint (prompt_cache_key, previous_response_id, or first message hash)
	// so parallel conversations sharing one API key do NOT bleed tokens across projects!
	convFP := deriveConversationFingerprint(rawBody)
	sum := sha256.Sum256([]byte(rt.harness + "|" + rt.workflow + "|" + rt.provider + "|" + authTag + "|" + convFP))
	return hex.EncodeToString(sum[:16])
}

func deriveConversationFingerprint(rawBody []byte) string {
	if len(rawBody) == 0 {
		return "empty"
	}
	var m map[string]any
	if err := json.Unmarshal(rawBody, &m); err != nil {
		return "raw"
	}
	if k, ok := m["prompt_cache_key"].(string); ok && k != "" {
		return "pck:" + k
	}
	if k, ok := m["previous_response_id"].(string); ok && k != "" {
		return "pri:" + k
	}
	// Hash first user message (skipping static system/developer prompts so independent
	// conversations don't collide on one shared session ID).
	if msgs, ok := m["messages"].([]any); ok && len(msgs) > 0 {
		target := msgs[0]
		for _, rawMsg := range msgs {
			if mm, ok := rawMsg.(map[string]any); ok {
				if role, _ := mm["role"].(string); role != "system" && role != "developer" {
					target = rawMsg
					break
				}
			}
		}
		b, _ := json.Marshal(target)
		h := sha256.Sum256(b)
		return "m0:" + hex.EncodeToString(h[:8])
	}
	if inp, ok := m["input"]; ok && inp != nil {
		b, _ := json.Marshal(inp)
		h := sha256.Sum256(b)
		return "in:" + hex.EncodeToString(h[:8])
	}
	if contents, ok := m["contents"].([]any); ok && len(contents) > 0 {
		b, _ := json.Marshal(contents[0])
		h := sha256.Sum256(b)
		return "c0:" + hex.EncodeToString(h[:8])
	}
	return "default"
}

func (s *Server) isAllowedHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	s.mu.RLock()
	ok := s.allowedHosts[h]
	s.mu.RUnlock()
	return ok
}

// mergeUnknownVocabCounts records unknown-but-clean mime/type/model
// vocabulary that passed scan-and-pass inversion, by kind only. The
// values themselves never enter the audit log (mime kinds collapse
// to type/other via schema.SanitizeMimeKind).
func mergeUnknownVocabCounts(ruleCounts map[string]int, res *schema.WalkResult) {
	for kind, n := range res.UnknownVocabPassed {
		switch kind {
		case "mime", "type", "model":
			ruleCounts["unknown_vocab_passed_"+kind] += n
		default:
			ruleCounts["unknown_vocab_passed_other"] += n
		}
	}
}

func unknownVocabCounts(res *schema.WalkResult) map[string]int {
	if res == nil || len(res.UnknownVocabPassed) == 0 {
		return nil
	}
	m := make(map[string]int)
	mergeUnknownVocabCounts(m, res)
	return m
}

// sanitizeAuditPath removes dynamic path tails so audit logs never persist sensitive path segments.
func sanitizeAuditPath(p string) string {
	switch {
	case strings.HasPrefix(p, "/v1/chat/completions"):
		return "/v1/chat/completions"
	case strings.HasPrefix(p, "/api/v1/chat/completions"):
		return "/api/v1/chat/completions"
	case strings.HasPrefix(p, "/v1/responses"):
		return "/v1/responses"
	case strings.HasPrefix(p, "/v1/messages"):
		return "/v1/messages"
	case strings.HasPrefix(p, "/v1/models"), strings.HasPrefix(p, "/api/v1/models"):
		return "/v1/models"
	case strings.HasPrefix(p, "/v1beta/"):
		return "/v1beta/*"
	default:
		return "/<redacted-path>"
	}
}

// Audit count keys are strict-allowlisted: only known detector rule
// IDs / category names (detector.KnownAuditKeys), b64:-prefixed forms
// thereof, custom_entity:<category>, blockctx_<allowlisted context or
// hashed key>, and already-hashed keys pass verbatim. Anything else —
// including slug-shaped client strings like x-<name> that a shape regex
// would pass — is hashed with its length so the audit log stays
// metadata-only and bounded.
var auditHashKeyRe = regexp.MustCompile(`^(?:blockctx_)?key_sha256_[0-9a-f]{12}_len\d+$`)

var auditBlockCtxKeys = func() map[string]bool {
	m := map[string]bool{"__key__": true, "__other__": true}
	for _, k := range []string{
		"model", "role", "type", "tool_call_id", "tool_use_id", "call_id",
		"finish_reason", "stop_reason", "signature", "encrypted_content",
		"cache_control", "response_format", "encoding_format",
		"tool_choice", "author", "name", "id", "content", "text",
		"thinking", "data", "input", "args", "arguments", "response",
		"metadata", "messages", "tools", "tool_calls", "function",
		"functionCall", "functionResponse", "functionDeclarations",
		"system", "prompt", "summary", "reasoning_content", "output",
		"result", "description", "title", "value", "key", "url", "path",
		"source", "media_type", "mimeType", "image_url", "file_url",
		"audio_url", "inlineData", "inline_data", "fileData", "file_data",
		"mime_type", "mediaType", "content_type", "contentType", "mime",
	} {
		m[k] = true
	}
	return m
}()

func auditKeyAllowed(k string) bool {
	if k == "multimodal_stripped" || k == "multimodal_unstripped" {
		return true
	}
	if detector.KnownAuditKeys()[k] || auditHashKeyRe.MatchString(k) {
		return true
	}
	// b64:/b64:b64: prefixed rule IDs from nested decoding.
	rest := k
	for strings.HasPrefix(rest, "b64:") {
		rest = strings.TrimPrefix(rest, "b64:")
	}
	if rest != k && detector.KnownAuditKeys()[rest] {
		return true
	}
	if strings.HasPrefix(k, "custom_entity:") {
		return detector.KnownAuditKeys()[strings.TrimPrefix(k, "custom_entity:")]
	}
	if strings.HasPrefix(k, "blockctx_") {
		return auditBlockCtxKeys[strings.TrimPrefix(k, "blockctx_")]
	}
	return false
}

const maxAuditCountKeys = 64

func sanitizeAuditKey(k string) string {
	if auditKeyAllowed(k) {
		return k
	}
	sum := sha256.Sum256([]byte(k))
	return "key_sha256_" + hex.EncodeToString(sum[:6]) + "_len" + fmt.Sprint(len(k))
}

func sanitizeAuditCounts(in map[string]int) map[string]int {
	if len(in) == 0 {
		return in
	}
	out := make(map[string]int, len(in))
	for k, v := range in {
		sk := sanitizeAuditKey(k)
		if _, ok := out[sk]; !ok && len(out) >= maxAuditCountKeys {
			sk = "__other__"
		}
		out[sk] += v
	}
	return out
}

// Multimodal kinds are allowlisted too: fixed kind vocabulary, or
// mimeType:/media_type:/data: followed by an allowlisted mime type
// (schema.SanitizeMimeKind collapses slug subtypes to type/other).
// Anything else is hashed.
var auditKindVocab = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range []string{
		"image", "image_url", "input_image", "image_file", "document",
		"input_file", "input_audio", "audio", "file", "video",
		"input_video", "base64", "inlineData", "inline_data", "fileData", "file_url",
		"file_data", "audio_url", "video_url",
		"source:url", "source:base64", "source:file",
	} {
		m[k] = true
	}
	return m
}()

func sanitizeAuditKind(k string) string {
	if auditKindVocab[k] {
		return k
	}
	for _, prefix := range []string{"mimeType:", "media_type:", "mime_type:", "data:"} {
		if strings.HasPrefix(k, prefix) {
			return prefix + schema.SanitizeMimeKind(strings.TrimPrefix(k, prefix))
		}
	}
	return sanitizeAuditKey(k)
}

func sanitizeAuditKinds(in []string) []string {
	if len(in) == 0 {
		return in
	}
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, k := range in {
		sk := sanitizeAuditKind(k)
		if !seen[sk] {
			seen[sk] = true
			out = append(out, sk)
		}
		if len(out) >= 16 {
			break
		}
	}
	return out
}

func (s *Server) logEvent(p *config.Policy, rt routeInfo, mode, action string, status int, rules, cats map[string]int, mm []string, reason string, start time.Time) {
	if s.auditor == nil {
		return
	}
	safeHarness := rt.harness
	switch safeHarness {
	case "goose", "hermes", "amuse", "muse", "generic":
	default:
		safeHarness = "<custom>"
	}
	safeWorkflow := rt.workflow
	if _, ok := p.Workflows[safeWorkflow]; !ok {
		safeWorkflow = "<unknown>"
	}
	safeProvider := rt.provider
	if _, ok := p.Upstreams[safeProvider]; !ok {
		safeProvider = "<unknown>"
	}
	s.auditor.Log(audit.Event{
		Harness:       safeHarness,
		Workflow:      safeWorkflow,
		Mode:          mode,
		Provider:      safeProvider,
		Path:          sanitizeAuditPath(rt.upstreamPath),
		Action:        action,
		StatusCode:    status,
		RuleCounts:    sanitizeAuditCounts(rules),
		CategoryCount: sanitizeAuditCounts(cats),
		Multimodal:    sanitizeAuditKinds(mm),
		Reason:        reason,
		LatencyMS:     time.Since(start).Milliseconds(),
	})
}

var allowedOutboundHeaders = map[string]bool{
	"authorization":       true,
	"x-api-key":           true,
	"x-goog-api-key":      true,
	"anthropic-version":   true,
	"anthropic-beta":      true,
	"openai-beta":         true,
	"openai-organization": true,
	"openai-project":      true,
	"http-referer":        true,
	"x-title":             true,
	"x-opencode-session":  true,
	"content-type":        true,
	"accept":              true,
	"user-agent":          true,
}

func copyAllowedHeaders(dst, src http.Header) {
	for k, vals := range src {
		if !allowedOutboundHeaders[strings.ToLower(k)] {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func buildTargetURLStruct(base, subPath, rawQuery string) (*url.URL, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, err
	}
	basePath := strings.TrimRight(u.Path, "/")
	if !strings.HasPrefix(subPath, "/") {
		subPath = "/" + subPath
	}
	u.Path = basePath + subPath
	u.RawPath = ""
	u.RawQuery = rawQuery
	u.Fragment = ""
	return u, nil
}

func rewriteModelField(raw []byte, newModel string) ([]byte, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, false
	}
	if _, ok := m["model"]; !ok {
		return nil, false
	}
	m["model"] = newModel
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return nil, false
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), true
}

func applyCloudOverrides(raw []byte, provider, upstreamPath, modelOverride, effort string) ([]byte, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, false
	}
	changed := false
	if modelOverride != "" {
		if _, hasModel := m["model"]; hasModel {
			m["model"] = modelOverride
			changed = true
		}
	}
	if effort != "" {
		switch provider {
		case "openai", "openrouter", "opencode", "meta":
			if strings.HasPrefix(upstreamPath, "/v1/responses") {
				if rObj, ok := m["reasoning"].(map[string]any); ok {
					rObj["effort"] = effort
				} else {
					m["reasoning"] = map[string]any{"effort": effort}
				}
				changed = true
			} else if strings.Contains(upstreamPath, "/chat/completions") {
				m["reasoning_effort"] = effort
				changed = true
			}
		}
	}
	if !changed {
		return nil, false
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return nil, false
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), true
}

func writeGateError(w http.ResponseWriter, provider string, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Airlock-Blocked", "true")
	w.WriteHeader(status)

	var body any
	switch provider {
	case "anthropic":
		body = map[string]any{
			"type": "error",
			"error": map[string]any{
				"type":    code,
				"message": msg,
			},
		}
	case "gemini":
		body = map[string]any{
			"error": map[string]any{
				"code":    status,
				"status":  "PERMISSION_DENIED",
				"message": msg,
			},
		}
	default:
		body = map[string]any{
			"error": map[string]any{
				"type":    "airlock_policy_error",
				"code":    code,
				"message": msg,
			},
		}
	}
	_ = json.NewEncoder(w).Encode(body)
}

func toSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		m[s] = true
	}
	return m
}

func tallyFindings(findings []detector.Finding) (map[string]int, map[string]int) {
	rules := map[string]int{}
	cats := map[string]int{}
	for _, f := range findings {
		rules[f.RuleID]++
		cats[f.Category]++
	}
	return rules, cats
}

func sortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// CheckLocalHealth probes the configured loopback local backend and verifies DefaultModel if set.
func CheckLocalHealth(baseURL, expectedModel string) (bool, error) {
	c := &http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get(strings.TrimRight(baseURL, "/") + "/v1/models")
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return false, errors.New(resp.Status)
	}
	if expectedModel == "" {
		return true, nil
	}
	var body struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return false, nil
	}
	for _, m := range body.Data {
		if m.ID == expectedModel {
			return true, nil
		}
	}
	return false, nil
}

// translateResponsesToChatCompletions converts an OpenAI /v1/responses request payload into
// a standard /v1/chat/completions payload so local oMLX backends handle diverted requests seamlessly.
func translateResponsesToChatCompletions(rawBody []byte) ([]byte, bool) {
	dec := json.NewDecoder(bytes.NewReader(rawBody))
	dec.UseNumber()
	var req map[string]any
	if err := dec.Decode(&req); err != nil || req == nil {
		return nil, false
	}
	var msgs []any
	if inst, ok := req["instructions"].(string); ok && inst != "" {
		msgs = append(msgs, map[string]any{"role": "system", "content": inst})
	}
	switch inp := req["input"].(type) {
	case string:
		msgs = append(msgs, map[string]any{"role": "user", "content": inp})
	case []any:
		for _, item := range inp {
			im, ok := item.(map[string]any)
			if !ok {
				continue
			}
			role, _ := im["role"].(string)
			if role == "" {
				role = "user"
			}
			if content, has := im["content"]; has {
				msgs = append(msgs, map[string]any{"role": role, "content": content})
			}
		}
	default:
		if existing, ok := req["messages"].([]any); ok {
			msgs = existing
		}
	}
	if len(msgs) == 0 {
		return nil, false
	}
	out := map[string]any{
		"model":    req["model"],
		"messages": msgs,
	}
	if s, ok := req["stream"]; ok {
		out["stream"] = s
	}
	if mt, ok := req["max_output_tokens"]; ok {
		out["max_tokens"] = mt
	}
	if temp, ok := req["temperature"]; ok {
		out["temperature"] = temp
	}
	if rawTools, ok := req["tools"].([]any); ok && len(rawTools) > 0 {
		var chatTools []any
		for _, rt := range rawTools {
			tm, ok := rt.(map[string]any)
			if !ok {
				continue
			}
			if t, _ := tm["type"].(string); t == "function" {
				if _, hasFn := tm["function"]; hasFn {
					chatTools = append(chatTools, tm)
				} else if name, _ := tm["name"].(string); name != "" {
					chatTools = append(chatTools, map[string]any{
						"type": "function",
						"function": map[string]any{
							"name":        name,
							"description": tm["description"],
							"parameters":  tm["parameters"],
						},
					})
				}
			}
		}
		if len(chatTools) > 0 {
			out["tools"] = chatTools
		}
	}
	if tc, ok := req["tool_choice"]; ok {
		out["tool_choice"] = tc
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, false
	}
	return b, true
}

func buildResponsesObject(text string, toolCalls []map[string]any, inTok, outTok int) map[string]any {
	var output []any
	if text != "" || len(toolCalls) == 0 {
		output = append(output, map[string]any{
			"type": "message",
			"role": "assistant",
			"content": []any{
				map[string]any{"type": "output_text", "text": text},
			},
		})
	}
	for _, tc := range toolCalls {
		fn, _ := tc["function"].(map[string]any)
		output = append(output, map[string]any{
			"type":      "function_call",
			"call_id":   tc["id"],
			"name":      fn["name"],
			"arguments": fn["arguments"],
		})
	}
	return map[string]any{
		"id":     "resp_airlock",
		"object": "response",
		"status": "completed",
		"output": output,
		"usage": map[string]any{
			"input_tokens":  inTok,
			"output_tokens": outTok,
		},
	}
}

func writeResponsesFromChat(w http.ResponseWriter, resp *http.Response) (int, error) {
	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		if hopByHopHeaders[lk] || lk == "content-length" {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/event-stream") {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(resp.StatusCode)
		flusher, _ := w.(http.Flusher)

		br := bufio.NewReaderSize(resp.Body, 64*1024)
		var fullText strings.Builder
		toolMap := make(map[int]map[string]any)
		var toolOrder []int
		var inTok, outTok int

		for {
			line, err := br.ReadString('\n')
			trimmed := strings.TrimRight(line, "\r\n")
			if strings.HasPrefix(trimmed, "data: ") {
				payload := strings.TrimPrefix(trimmed, "data: ")
				if payload != "[DONE]" {
					var chunk map[string]any
					if jerr := json.Unmarshal([]byte(payload), &chunk); jerr == nil {
						if u, ok := chunk["usage"].(map[string]any); ok {
							if v, ok := u["prompt_tokens"].(float64); ok {
								inTok = int(v)
							}
							if v, ok := u["completion_tokens"].(float64); ok {
								outTok = int(v)
							}
						}
						if choices, ok := chunk["choices"].([]any); ok && len(choices) > 0 {
							if ch, ok := choices[0].(map[string]any); ok {
								if delta, ok := ch["delta"].(map[string]any); ok {
									if txt, ok := delta["content"].(string); ok && txt != "" {
										fullText.WriteString(txt)
										ev, _ := json.Marshal(map[string]any{
											"type":  "response.output_text.delta",
											"delta": txt,
										})
										_, _ = fmt.Fprintf(w, "event: response.output_text.delta\ndata: %s\n\n", ev)
										if flusher != nil {
											flusher.Flush()
										}
									}
									if tcs, ok := delta["tool_calls"].([]any); ok {
										for _, rawTC := range tcs {
											tc, ok := rawTC.(map[string]any)
											if !ok {
												continue
											}
											idx := 0
											if fidx, ok := tc["index"].(float64); ok {
												idx = int(fidx)
											}
											entry, exists := toolMap[idx]
											if !exists {
												entry = map[string]any{
													"id":       tc["id"],
													"function": map[string]any{"name": "", "arguments": ""},
												}
												toolMap[idx] = entry
												toolOrder = append(toolOrder, idx)
											}
											if id, ok := tc["id"].(string); ok && id != "" {
												entry["id"] = id
											}
											if fn, ok := tc["function"].(map[string]any); ok {
												efn := entry["function"].(map[string]any)
												if n, ok := fn["name"].(string); ok && n != "" {
													efn["name"] = efn["name"].(string) + n
												}
												if a, ok := fn["arguments"].(string); ok && a != "" {
													efn["arguments"] = efn["arguments"].(string) + a
												}
											}
										}
									}
								}
							}
						}
					}
				}
			}
			if err != nil {
				break
			}
		}

		var toolCalls []map[string]any
		for _, idx := range toolOrder {
			toolCalls = append(toolCalls, toolMap[idx])
		}
		doneEv, _ := json.Marshal(map[string]any{
			"type":     "response.completed",
			"response": buildResponsesObject(fullText.String(), toolCalls, inTok, outTok),
		})
		_, _ = fmt.Fprintf(w, "event: response.completed\ndata: %s\n\n", doneEv)
		if flusher != nil {
			flusher.Flush()
		}
		return resp.StatusCode, nil
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		return http.StatusBadGateway, err
	}
	var cc map[string]any
	if err := json.Unmarshal(raw, &cc); err == nil {
		var txt string
		var toolCalls []map[string]any
		if choices, ok := cc["choices"].([]any); ok && len(choices) > 0 {
			if ch, ok := choices[0].(map[string]any); ok {
				if msg, ok := ch["message"].(map[string]any); ok {
					txt, _ = msg["content"].(string)
					if tcs, ok := msg["tool_calls"].([]any); ok {
						for _, rawTC := range tcs {
							if tc, ok := rawTC.(map[string]any); ok {
								toolCalls = append(toolCalls, tc)
							}
						}
					}
				}
			}
		}
		if outBytes, err := json.Marshal(buildResponsesObject(txt, toolCalls, 0, 0)); err == nil {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Del("Content-Length")
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(outBytes)
			return resp.StatusCode, nil
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(raw)
	return resp.StatusCode, nil
}
