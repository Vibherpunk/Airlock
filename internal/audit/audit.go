package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Event is a zero-leak structured audit record.
// It NEVER contains raw prompt text, secret values, PII values, or response bodies.
type Event struct {
	Timestamp     string         `json:"ts"`
	Harness       string         `json:"harness"`
	Workflow      string         `json:"workflow"`
	Mode          string         `json:"mode"`
	Provider      string         `json:"provider"`
	Path          string         `json:"path"`
	Action        string         `json:"action"` // allow, block, local_route, redact_forward, error
	StatusCode    int            `json:"status"`
	RuleCounts    map[string]int `json:"rules,omitempty"`
	CategoryCount map[string]int `json:"categories,omitempty"`
	Multimodal    []string       `json:"multimodal,omitempty"`
	Reason        string         `json:"reason,omitempty"`
	LatencyMS     int64          `json:"latency_ms"`
}

// Logger writes JSONL audit events with strict 0600 file permissions.
type Logger struct {
	mu   sync.Mutex
	path string
}

// NewLogger initializes a zero-leak audit logger at path.
func NewLogger(path string) (*Logger, error) {
	if path == "" {
		return &Logger{}, nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Logger{path: path}, nil
}

// Log appends one metadata-only JSONL record to disk.
func (l *Logger) Log(ev Event) {
	if l == nil || l.path == "" {
		return
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	b = append(b, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(b)
	_ = f.Close()
}
