package detector

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

// System1Router uses a fast local inference model (e.g. oMLX on 127.0.0.1:8000) to classify
// whether an outbound prompt contains sensitive personal financial, medical/health, legal,
// tax, or private identity context that should stay local-only rather than going to cloud.
type System1Router struct {
	BaseURL string
	Model   string
	APIKey  string
	Client  *http.Client
}

// NewSystem1Router constructs a bounded-timeout System 1 routing classifier.
func NewSystem1Router(baseURL, model, apiKey string, client *http.Client) *System1Router {
	if client == nil {
		client = &http.Client{
			Timeout: 1500 * time.Millisecond,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &System1Router{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Model:   model,
		APIKey:  apiKey,
		Client:  client,
	}
}

// ShouldRouteLocal returns true if the System 1 classifier recommends routing to local inference.
// Fails safe to false (cloud_gated with deterministic regex/AST sanitization) if local is unreachable.
func (r *System1Router) ShouldRouteLocal(ctx context.Context, text string) bool {
	if r == nil || r.BaseURL == "" || len(strings.TrimSpace(text)) < 12 {
		return false
	}
	if len(text) > 4000 {
		cut := 4000
		for cut > 0 && (text[cut]&0xC0) == 0x80 {
			cut--
		}
		text = text[:cut]
	}

	sys := `Classify if this prompt/data belongs to private accounting/QBO bookkeeping, tax returns, personal banking, medical/PHI records, or sensitive legal/identity matters that should stay on local hardware. Reply ONLY strict JSON: {"route":"local"} or {"route":"cloud"}.`
	body, err := json.Marshal(map[string]any{
		"model":       r.Model,
		"temperature": 0,
		"max_tokens":  32,
		"messages": []map[string]string{
			{"role": "system", "content": sys},
			{"role": "user", "content": text},
		},
	})
	if err != nil {
		return false
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.BaseURL+"/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	if r.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+r.APIKey)
	}

	resp, err := r.Client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if err != nil {
		return false
	}

	var cc struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(rawResp, &cc); err != nil || len(cc.Choices) == 0 {
		return false
	}
	content := strings.TrimSpace(cc.Choices[0].Message.Content)
	if strings.HasPrefix(content, "```") {
		if idx := strings.Index(content, "\n"); idx >= 0 {
			content = content[idx+1:]
		}
		content = strings.TrimSuffix(strings.TrimSpace(content), "```")
	}
	var res struct {
		Route string `json:"route"`
	}
	if err := json.Unmarshal([]byte(content), &res); err != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(res.Route), "local")
}
