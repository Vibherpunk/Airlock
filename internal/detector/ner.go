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

// LocalNER queries a local OpenAI-compatible inference endpoint (such as oMLX on 127.0.0.1:8000)
// to detect unstructured soft PII (unlisted person names, organizations, and street addresses)
// before outbound requests are vaulted and forwarded to cloud models.
type LocalNER struct {
	BaseURL string
	Model   string
	APIKey  string
	Client  *http.Client
}

// NewLocalNER constructs a LocalNER client with a bounded timeout and no redirect following.
func NewLocalNER(baseURL, model, apiKey string, client *http.Client) *LocalNER {
	if client == nil {
		client = &http.Client{
			Timeout: 2500 * time.Millisecond,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &LocalNER{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Model:   model,
		APIKey:  apiKey,
		Client:  client,
	}
}

// NEREntity represents a single unstructured entity discovered by local NER.
type NEREntity struct {
	Value    string `json:"value"`
	Category string `json:"category"` // person | org | address
}

// Extract returns verbatim soft-PII entities found in text, failing open (nil) if the local
// inference backend is unreachable, slow, or returns malformed JSON.
func (n *LocalNER) Extract(ctx context.Context, text string) []NEREntity {
	if n == nil || n.BaseURL == "" || len(strings.TrimSpace(text)) < 12 {
		return nil
	}
	if len(text) > 12000 {
		// Truncate on a valid UTF-8 boundary.
		cut := 12000
		for cut > 0 && (text[cut]&0xC0) == 0x80 {
			cut--
		}
		text = text[:cut]
	}

	sys := `Extract only verbatim unstructured PII entities from the user text: person names ("person"), company/organization names ("org"), and physical street addresses ("address"). Return strict JSON: {"entities":[{"value":"exact substring","category":"person|org|address"}]}. Omit generic nouns, code identifiers, and placeholders.`
	body, err := json.Marshal(map[string]any{
		"model":       n.Model,
		"temperature": 0,
		"max_tokens":  256,
		"messages": []map[string]string{
			{"role": "system", "content": sys},
			{"role": "user", "content": text},
		},
	})
	if err != nil {
		return nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.BaseURL+"/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/json")
	if n.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+n.APIKey)
	}

	resp, err := n.Client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil
	}

	var cc struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(rawResp, &cc); err != nil || len(cc.Choices) == 0 {
		return nil
	}

	content := strings.TrimSpace(cc.Choices[0].Message.Content)
	// Strip optional markdown code fences if the local model wrapped JSON.
	if strings.HasPrefix(content, "```") {
		if idx := strings.Index(content, "\n"); idx >= 0 {
			content = content[idx+1:]
		}
		content = strings.TrimSuffix(strings.TrimSpace(content), "```")
	}

	var parsed struct {
		Entities []NEREntity `json:"entities"`
	}
	if err := json.Unmarshal([]byte(content), &parsed); err != nil {
		return nil
	}

	seen := make(map[string]bool)
	var out []NEREntity
	for _, ent := range parsed.Entities {
		val := strings.TrimSpace(ent.Value)
		cat := strings.ToLower(strings.TrimSpace(ent.Category))
		if len(val) < 3 || strings.Contains(val, "AIRLOCK_") || seen[val] {
			continue
		}
		if cat != "person" && cat != "org" && cat != "address" {
			continue
		}
		// Only accept substrings that actually appear verbatim in the input text.
		if !strings.Contains(text, val) {
			continue
		}
		seen[val] = true
		out = append(out, NEREntity{Value: val, Category: cat})
	}
	return out
}
