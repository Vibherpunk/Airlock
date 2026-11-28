package proxy

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Vibherpunk/airlock/internal/audit"
	"github.com/Vibherpunk/airlock/internal/config"
)

//go:embed ui.html
var uiHTMLTemplate string

func generateCSRFToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	// Reject cross-site requests to /ui and /ui/api/* (anti-CSRF & anti-DNS-rebinding).
	secSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if secSite != "" && secSite != "none" && secSite != "same-origin" {
		writeGateError(w, "openai", http.StatusForbidden, "airlock_ui_cross_site", "Cross-site requests to Airlock UI are blocked")
		return
	}
	if orig := strings.TrimSpace(r.Header.Get("Origin")); orig != "" {
		// Allow only exact loopback same-origin requests.
		if orig != "http://"+r.Host && orig != "https://"+r.Host {
			writeGateError(w, "openai", http.StatusForbidden, "airlock_ui_origin", "Cross-origin requests to Airlock UI are blocked")
			return
		}
	}

	switch {
	case r.Method == http.MethodGet && (r.URL.Path == "/ui" || r.URL.Path == "/ui/"):
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
		w.Header().Set("Cache-Control", "no-store")
		html := strings.Replace(uiHTMLTemplate, "__AIRLOCK_CSRF__", s.csrfToken, 1)
		_, _ = w.Write([]byte(html))
		return

	case r.Method == http.MethodGet && r.URL.Path == "/ui/api/state":
		if !s.validCSRF(r) {
			writeGateError(w, "openai", http.StatusForbidden, "airlock_csrf_invalid", "Invalid CSRF token")
			return
		}
		s.handleUIState(w)
		return

	case r.Method == http.MethodPost && r.URL.Path == "/ui/api/update":
		if !s.validCSRF(r) {
			writeGateError(w, "openai", http.StatusForbidden, "airlock_csrf_invalid", "Invalid CSRF token")
			return
		}
		s.handleUIUpdate(w, r)
		return

	case r.Method == http.MethodPost && r.URL.Path == "/ui/api/omlx-restart":
		if !s.validCSRF(r) {
			writeGateError(w, "openai", http.StatusForbidden, "airlock_csrf_invalid", "Invalid CSRF token")
			return
		}
		s.handleOMLXRestart(w)
		return

	default:
		http.NotFound(w, r)
	}
}

func (s *Server) validCSRF(r *http.Request) bool {
	got := []byte(strings.TrimSpace(r.Header.Get("X-Airlock-CSRF")))
	return subtle.ConstantTimeCompare(got, []byte(s.csrfToken)) == 1
}

func (s *Server) handleUIState(w http.ResponseWriter) {
	p := s.getPolicy()
	omlxModels, omlxUp := probeLocalModels(p.Local.BaseURL)
	tbEnabled, tbTokens := readOMLXThinkingBudget(p.Local.DefaultModel)
	recent := readRecentAudit(p.AuditLogPath, 15)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"enabled":               p.IsEnabled(),
		"policy":                p,
		"active_sessions":       s.sessions.ActiveSessions(),
		"omlx_up":               omlxUp,
		"omlx_models":           omlxModels,
		"omlx_thinking_enabled": tbEnabled,
		"omlx_thinking_tokens":  tbTokens,
		"recent_audit":          recent,
	})
}

type uiUpdateReq struct {
	Enabled             *bool             `json:"enabled,omitempty"`
	DisabledProviders   *[]string         `json:"disabled_providers,omitempty"`
	LocalDefaultModel   *string           `json:"local_default_model,omitempty"`
	CloudModelOverride  *string           `json:"cloud_model_override,omitempty"`
	ReasoningEffort     *string           `json:"reasoning_effort,omitempty"`
	WorkflowModes       map[string]string `json:"workflow_modes,omitempty"`
	OMLXThinkingEnabled *bool             `json:"omlx_thinking_enabled,omitempty"`
	OMLXThinkingTokens  *int              `json:"omlx_thinking_tokens,omitempty"`
}

func (s *Server) handleUIUpdate(w http.ResponseWriter, r *http.Request) {
	var req uiUpdateReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeGateError(w, "openai", http.StatusBadRequest, "airlock_ui_bad_json", "Invalid JSON body")
		return
	}

	cur := s.getPolicy()
	nextBytes, _ := json.Marshal(cur)
	var next config.Policy
	_ = json.Unmarshal(nextBytes, &next)

	if req.Enabled != nil {
		v := *req.Enabled
		next.Enabled = &v
	}
	if req.DisabledProviders != nil {
		clean := make([]string, 0, len(*req.DisabledProviders))
		for _, dp := range *req.DisabledProviders {
			dp = strings.ToLower(strings.TrimSpace(dp))
			if _, ok := next.Upstreams[dp]; ok {
				clean = append(clean, dp)
			}
		}
		next.DisabledProviders = clean
	}
	if req.LocalDefaultModel != nil {
		next.Local.DefaultModel = strings.TrimSpace(*req.LocalDefaultModel)
	}
	if req.CloudModelOverride != nil {
		next.CloudModelOverride = strings.TrimSpace(*req.CloudModelOverride)
	}
	if req.ReasoningEffort != nil {
		next.ReasoningEffort = strings.ToLower(strings.TrimSpace(*req.ReasoningEffort))
	}
	for wfName, modeStr := range req.WorkflowModes {
		wf, ok := next.Workflows[wfName]
		if !ok {
			continue
		}
		m := config.Mode(modeStr)
		if m != config.ModeLocalOnly && m != config.ModeCloudGated && m != config.ModeBlockOnly && m != config.ModeAuto {
			writeGateError(w, "openai", http.StatusBadRequest, "airlock_invalid_mode", "Invalid workflow mode: "+modeStr)
			return
		}
		wf.Mode = m
		// Keep security invariants satisfied when switching to auto/cloud_gated/block_only.
		if m != config.ModeLocalOnly {
			if m == config.ModeAuto {
				wf.BlockCategories = config.DefaultCloudBlockCategories()
				wf.RedactCategories = config.DefaultCloudRedactCategories()
				wf.LocalDivertCategories = config.DefaultAutoDivertCategories()
			} else if m == config.ModeCloudGated {
				wf.BlockCategories = config.DefaultCloudBlockCategories()
				wf.RedactCategories = config.DefaultCloudRedactCategories()
				wf.LocalDivertCategories = nil
			} else {
				wf.BlockCategories = append(config.DefaultCloudBlockCategories(), config.DefaultCloudRedactCategories()...)
				wf.RedactCategories = nil
				wf.LocalDivertCategories = nil
			}
			wf.AllowMultimodal = false
		} else {
			wf.BlockCategories = []string{"secret"}
			wf.RedactCategories = nil
			wf.AllowMultimodal = true
		}
		next.Workflows[wfName] = wf
	}

	if err := next.Validate(); err != nil {
		writeGateError(w, "openai", http.StatusBadRequest, "airlock_invalid_policy", err.Error())
		return
	}
	if s.policyPath != "" {
		if err := next.Save(s.policyPath); err != nil {
			writeGateError(w, "openai", http.StatusInternalServerError, "airlock_save_error", err.Error())
			return
		}
	}
	s.applyPolicy(&next)

	omlxChanged := false
	if req.OMLXThinkingEnabled != nil {
		tokens := 2048
		if req.OMLXThinkingTokens != nil && *req.OMLXThinkingTokens > 0 {
			tokens = *req.OMLXThinkingTokens
		}
		if changed, err := writeOMLXThinkingBudget(next.Local.DefaultModel, *req.OMLXThinkingEnabled, tokens); err == nil {
			omlxChanged = changed
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":           true,
		"enabled":      next.IsEnabled(),
		"omlx_changed": omlxChanged,
	})
}

func (s *Server) handleOMLXRestart(w http.ResponseWriter) {
	cmd := exec.Command("/opt/homebrew/bin/omlx", "restart")
	out, err := cmd.CombinedOutput()
	if err != nil {
		writeGateError(w, "openai", http.StatusInternalServerError, "airlock_omlx_restart_failed", strings.TrimSpace(string(out)))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

func probeLocalModels(baseURL string) ([]string, bool) {
	c := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := c.Get(strings.TrimRight(baseURL, "/") + "/v1/models")
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, false
	}
	var body struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, true
	}
	var models []string
	for _, m := range body.Data {
		if !strings.Contains(strings.ToLower(m.ID), "tts") {
			models = append(models, m.ID)
		}
	}
	return models, true
}

func readOMLXThinkingBudget(modelID string) (bool, int) {
	home, _ := os.UserHomeDir()
	b, err := os.ReadFile(filepath.Join(home, ".omlx", "model_settings.json"))
	if err != nil {
		return false, 0
	}
	var root map[string]any
	if err := json.Unmarshal(b, &root); err != nil {
		return false, 0
	}
	models, _ := root["models"].(map[string]any)
	m, _ := models[modelID].(map[string]any)
	if m == nil {
		return false, 0
	}
	enabled, _ := m["thinking_budget_enabled"].(bool)
	tokens := 0
	if f, ok := m["thinking_budget_tokens"].(float64); ok {
		tokens = int(f)
	}
	return enabled, tokens
}

func writeOMLXThinkingBudget(modelID string, enabled bool, tokens int) (bool, error) {
	if modelID == "" {
		return false, nil
	}
	home, _ := os.UserHomeDir()
	path := filepath.Join(home, ".omlx", "model_settings.json")
	b, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	var root map[string]any
	if err := json.Unmarshal(b, &root); err != nil {
		return false, err
	}
	models, ok := root["models"].(map[string]any)
	if !ok || models == nil {
		models = map[string]any{}
		root["models"] = models
	}
	m, _ := models[modelID].(map[string]any)
	if m == nil {
		m = map[string]any{}
		models[modelID] = m
	}
	oldEn, _ := m["thinking_budget_enabled"].(bool)
	oldTok := 0
	if f, ok := m["thinking_budget_tokens"].(float64); ok {
		oldTok = int(f)
	}
	if oldEn == enabled && (!enabled || oldTok == tokens) {
		return false, nil
	}
	m["thinking_budget_enabled"] = enabled
	if enabled {
		m["thinking_budget_tokens"] = tokens
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".model_settings-*.tmp")
	if err != nil {
		return false, err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(append(out, '\n')); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return false, err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return false, err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return false, err
	}
	return true, nil
}

func readRecentAudit(path string, limit int) []audit.Event {
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}
	out := make([]audit.Event, 0, len(lines))
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err == nil {
			out = append(out, ev)
		}
	}
	return out
}
