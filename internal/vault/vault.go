package vault

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	TokenPrefix        = "AIRLOCK_"
	maxEntriesPerVault = 2000
)

// Session holds a RAM-only, thread-safe reversible mapping for one isolated session.
// Secrets are NEVER stored here (secrets hard-block before reaching the vault).
// Compiled strings.Replacer instances are cached so single-pass replacement is O(len(text))
// without quadratic sorting or nested-token corruption.
type Session struct {
	mu           sync.RWMutex
	forward      map[string]string
	reverse      map[string]string
	counters     map[string]int
	maxTokLen    int
	lastUsed     time.Time
	fwdReplacer  *strings.Replacer
	revReplacer  *strings.Replacer
	escReplacer  *strings.Replacer
}

func newSession(now time.Time) *Session {
	return &Session{
		forward:  make(map[string]string),
		reverse:  make(map[string]string),
		counters: make(map[string]int),
		lastUsed: now,
	}
}

// GetOrCreate deterministically maps raw -> AIRLOCK_<TAG>_<NN> within this session.
func (s *Session) GetOrCreate(category, raw string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastUsed = time.Now()
	if tok, ok := s.forward[raw]; ok {
		return tok
	}
	if len(s.forward) >= maxEntriesPerVault {
		// Cap unbounded RAM growth while still never leaking raw value: reuse overflow bucket token.
		return TokenPrefix + "OVERFLOW_00"
	}
	tag := normalizeTag(category)
	s.counters[tag]++
	tok := fmt.Sprintf("%s%s_%02d", TokenPrefix, tag, s.counters[tag])
	s.forward[raw] = tok
	s.reverse[tok] = raw
	if len(tok) > s.maxTokLen {
		s.maxTokLen = len(tok)
	}
	// Invalidate cached replacers; rebuilt lazily on next read.
	s.fwdReplacer = nil
	s.revReplacer = nil
	s.escReplacer = nil
	return tok
}

// ReplaceKnown performs single-pass longest-first replacement of previously vaulted strings.
func (s *Session) ReplaceKnown(text string) string {
	rep := s.getForwardReplacer()
	if rep == nil {
		return text
	}
	return rep.Replace(text)
}

// Rehydrate performs single-pass longest-first replacement of AIRLOCK_* tokens back to raw values.
func (s *Session) Rehydrate(text string) string {
	if !strings.Contains(text, TokenPrefix) {
		return text
	}
	rep := s.getReverseReplacer()
	if rep == nil {
		return text
	}
	return rep.Replace(text)
}

// RehydrateJSONFragment performs single-pass replacement where each restored value is
// escaped for safe inclusion inside an inner JSON string literal (e.g. tool call arguments / partial_json).
func (s *Session) RehydrateJSONFragment(text string) string {
	if !strings.Contains(text, TokenPrefix) {
		return text
	}
	rep := s.getEscapedReplacer()
	if rep == nil {
		return text
	}
	return rep.Replace(text)
}

// HasLongerPrefix returns true if any vaulted token in this session starts with tail
// and is strictly longer than tail (prevents premature replacement of AIRLOCK_ENT_100 when AIRLOCK_ENT_1000 exists).
func (s *Session) HasLongerPrefix(tail string) bool {
	if !strings.HasPrefix(tail, TokenPrefix) {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for tok := range s.reverse {
		if len(tok) > len(tail) && strings.HasPrefix(tok, tail) {
			return true
		}
	}
	return false
}

// MaxTokenLen returns the longest placeholder minted in this session (minimum len(TokenPrefix)+12).
func (s *Session) MaxTokenLen() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.maxTokLen < len(TokenPrefix)+12 {
		return len(TokenPrefix) + 12
	}
	return s.maxTokLen
}

// HasTokens returns true if this session has at least one reversible mapping.
func (s *Session) HasTokens() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.reverse) > 0
}

func (s *Session) getForwardReplacer() *strings.Replacer {
	s.mu.RLock()
	if len(s.forward) == 0 {
		s.mu.RUnlock()
		return nil
	}
	if s.fwdReplacer != nil {
		rep := s.fwdReplacer
		s.mu.RUnlock()
		return rep
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.forward) == 0 {
		return nil
	}
	if s.fwdReplacer != nil {
		return s.fwdReplacer
	}
	keys := make([]string, 0, len(s.forward))
	for k := range s.forward {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) > len(keys[j])
		}
		return keys[i] < keys[j]
	})
	oldnew := make([]string, 0, len(keys)*2)
	for _, k := range keys {
		oldnew = append(oldnew, k, s.forward[k])
	}
	s.fwdReplacer = strings.NewReplacer(oldnew...)
	return s.fwdReplacer
}

func (s *Session) getReverseReplacer() *strings.Replacer {
	s.mu.RLock()
	if len(s.reverse) == 0 {
		s.mu.RUnlock()
		return nil
	}
	if s.revReplacer != nil {
		rep := s.revReplacer
		s.mu.RUnlock()
		return rep
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.reverse) == 0 {
		return nil
	}
	if s.revReplacer != nil {
		return s.revReplacer
	}
	keys := sortedTokenKeys(s.reverse)
	oldnew := make([]string, 0, len(keys)*2)
	for _, k := range keys {
		oldnew = append(oldnew, k, s.reverse[k])
	}
	s.revReplacer = strings.NewReplacer(oldnew...)
	return s.revReplacer
}

func (s *Session) getEscapedReplacer() *strings.Replacer {
	s.mu.RLock()
	if len(s.reverse) == 0 {
		s.mu.RUnlock()
		return nil
	}
	if s.escReplacer != nil {
		rep := s.escReplacer
		s.mu.RUnlock()
		return rep
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.reverse) == 0 {
		return nil
	}
	if s.escReplacer != nil {
		return s.escReplacer
	}
	keys := sortedTokenKeys(s.reverse)
	oldnew := make([]string, 0, len(keys)*2)
	for _, k := range keys {
		oldnew = append(oldnew, k, escapeJSONStringBody(s.reverse[k]))
	}
	s.escReplacer = strings.NewReplacer(oldnew...)
	return s.escReplacer
}

func sortedTokenKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) > len(keys[j])
		}
		return keys[i] < keys[j]
	})
	return keys
}

func escapeJSONStringBody(raw string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(raw)
	s := strings.TrimSuffix(buf.String(), "\n")
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

// Store manages isolated RAM-only sessions with background and opportunistic TTL eviction.
type Store struct {
	mu       sync.Mutex
	ttl      time.Duration
	sessions map[string]*Session
	stopCh   chan struct{}
	once     sync.Once
}

// NewStore creates a RAM-only session store with TTL eviction and a background reaper.
func NewStore(ttl time.Duration) *Store {
	if ttl <= 0 {
		ttl = 2 * time.Hour
	}
	st := &Store{
		ttl:      ttl,
		sessions: make(map[string]*Session),
		stopCh:   make(chan struct{}),
	}
	interval := ttl / 4
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	if interval > 5*time.Minute {
		interval = 5 * time.Minute
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				st.mu.Lock()
				st.pruneLocked(time.Now())
				st.mu.Unlock()
			case <-st.stopCh:
				return
			}
		}
	}()
	return st
}

// Close stops the background TTL reaper.
func (st *Store) Close() {
	st.once.Do(func() {
		close(st.stopCh)
	})
}

// Get returns or creates a session by ID, pruning expired sessions opportunistically.
func (st *Store) Get(sessionID string) *Session {
	now := time.Now()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.pruneLocked(now)
	if s, ok := st.sessions[sessionID]; ok {
		s.mu.Lock()
		s.lastUsed = now
		s.mu.Unlock()
		return s
	}
	s := newSession(now)
	st.sessions[sessionID] = s
	return s
}

// Lookup returns an existing session without creating a new one.
func (st *Store) Lookup(sessionID string) *Session {
	now := time.Now()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.pruneLocked(now)
	return st.sessions[sessionID]
}

// ActiveSessions returns the count of non-expired sessions.
func (st *Store) ActiveSessions() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.pruneLocked(time.Now())
	return len(st.sessions)
}

func (st *Store) pruneLocked(now time.Time) {
	for id, s := range st.sessions {
		s.mu.RLock()
		expired := now.Sub(s.lastUsed) > st.ttl
		s.mu.RUnlock()
		if expired {
			delete(st.sessions, id)
		}
	}
}

func normalizeTag(category string) string {
	switch strings.ToLower(category) {
	case "pii_contact", "email":
		return "PII"
	case "entity", "person":
		return "ENT"
	case "address":
		return "ADDR"
	case "path":
		return "PATH"
	default:
		var b strings.Builder
		for i := 0; i < len(category) && b.Len() < 8; i++ {
			c := category[i]
			if c >= 'a' && c <= 'z' {
				b.WriteByte(c - 32)
			} else if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
				b.WriteByte(c)
			}
		}
		if b.Len() == 0 {
			return "TOK"
		}
		return b.String()
	}
}
