package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

var fuzzyAirlockRe = regexp.MustCompile(`(?i)\bairlock[\s_-]+([a-z0-9]+)[\s_-]+(\d+)\b`)

const (
	TokenPrefix        = "AIRLOCK_"
	maxEntriesPerVault = 2000
)

// Session holds a RAM-only, thread-safe reversible mapping for one isolated session.
// Secrets are NEVER stored here (secrets hard-block before reaching the vault).
// Compiled strings.Replacer instances are cached so single-pass replacement is O(len(text))
// without quadratic sorting or nested-token corruption.
type Session struct {
	mu               sync.RWMutex
	forward          map[string]string
	reverse          map[string]string
	counters         map[string]int
	maxTokLen        int
	lastUsed         time.Time
	formatPreserving bool
	onMutate         func()
	fwdReplacer      *strings.Replacer
	revReplacer      *strings.Replacer
	escReplacer      *strings.Replacer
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
	s.lastUsed = time.Now()
	if tok, ok := s.forward[raw]; ok {
		s.mu.Unlock()
		return tok
	}
	if len(s.forward) >= maxEntriesPerVault {
		// Cap unbounded RAM growth while still never leaking raw value: reuse overflow bucket token.
		s.mu.Unlock()
		return TokenPrefix + "OVERFLOW_00"
	}
	tag := normalizeTag(category)
	s.counters[tag]++
	n := s.counters[tag]
	var tok string
	if s.formatPreserving {
		tok = mintFormatPreserving(category, raw, n)
	}
	if tok == "" {
		tok = fmt.Sprintf("%s%s_%02d", TokenPrefix, tag, n)
	}
	// Never overwrite an existing reverse mapping on counter wrap/collision.
	for {
		if existing, exists := s.reverse[tok]; !exists || existing == raw {
			break
		}
		s.counters[tag]++
		n = s.counters[tag]
		tok = fmt.Sprintf("%s%s_%02d", TokenPrefix, tag, n)
	}
	s.forward[raw] = tok
	s.reverse[tok] = raw
	if len(tok) > s.maxTokLen {
		s.maxTokLen = len(tok)
	}
	// Invalidate cached replacers; rebuilt lazily on next read.
	s.fwdReplacer = nil
	s.revReplacer = nil
	s.escReplacer = nil
	cb := s.onMutate
	s.mu.Unlock()
	if cb != nil {
		cb()
	}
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

// Rehydrate performs single-pass longest-first replacement of AIRLOCK_* and synthetic tokens
// back to raw values, with fuzzy fallback for case/separator-mangled AIRLOCK_* tokens.
func (s *Session) Rehydrate(text string) string {
	rep := s.getReverseReplacer()
	if rep == nil {
		return text
	}
	out := rep.Replace(text)
	return s.rehydrateFuzzy(out, false)
}

// RehydrateJSONFragment performs single-pass replacement where each restored value is
// escaped for safe inclusion inside an inner JSON string literal (e.g. tool call arguments / partial_json).
func (s *Session) RehydrateJSONFragment(text string) string {
	rep := s.getEscapedReplacer()
	if rep == nil {
		return text
	}
	out := rep.Replace(text)
	return s.rehydrateFuzzy(out, true)
}

func (s *Session) rehydrateFuzzy(text string, jsonEscape bool) string {
	if !strings.Contains(strings.ToLower(text), "airlock") {
		return text
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return fuzzyAirlockRe.ReplaceAllStringFunc(text, func(m string) string {
		sub := fuzzyAirlockRe.FindStringSubmatch(m)
		if len(sub) != 3 {
			return m
		}
		norm := TokenPrefix + strings.ToUpper(sub[1]) + "_" + sub[2]
		if raw, ok := s.reverse[norm]; ok {
			if jsonEscape {
				return escapeJSONStringBody(raw)
			}
			return raw
		}
		return m
	})
}

// LongestTokenSuffixHold returns the length of the longest suffix of tail that is a strict
// prefix of any minted token in this session (supporting both AIRLOCK_* and synthetic tokens).
func (s *Session) LongestTokenSuffixHold(tail string) int {
	if tail == "" {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	best := 0
	for tok := range s.reverse {
		maxCheck := len(tok) - 1
		if len(tail) < maxCheck {
			maxCheck = len(tail)
		}
		for l := maxCheck; l > best; l-- {
			if strings.HasSuffix(tail, tok[:l]) {
				best = l
				break
			}
		}
	}
	return best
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

// Store manages isolated sessions with background and opportunistic TTL eviction,
// optional format-preserving synthetic tokens, and optional AES-256-GCM encrypted disk persistence.
type Store struct {
	mu               sync.Mutex
	saveMu           sync.Mutex
	ttl              time.Duration
	sessions         map[string]*Session
	formatPreserving bool
	persistPath      string
	persistKey       []byte
	lastDiskMtime    time.Time
	stopCh           chan struct{}
	once             sync.Once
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

// Close stops the background TTL reaper and persists active sessions if persistence is enabled.
func (st *Store) Close() {
	st.once.Do(func() {
		close(st.stopCh)
		_ = st.Save()
	})
}

// SetFormatPreserving enables or disables format-preserving synthetic placeholders for new sessions.
func (st *Store) SetFormatPreserving(enabled bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.formatPreserving = enabled
}

// EnablePersistence configures AES-256-GCM encrypted session persistence at vaultPath using keyPath.
// If keyPath does not exist, a random 32-byte key is created with 0600 permissions.
// Any existing non-expired sessions in vaultPath are loaded into memory immediately.
func (st *Store) EnablePersistence(vaultPath, keyPath string) error {
	key, err := loadOrCreateKey(keyPath)
	if err != nil {
		return err
	}
	st.mu.Lock()
	st.persistPath = vaultPath
	st.persistKey = key
	st.mu.Unlock()
	return st.loadFromDisk()
}

type persistedSession struct {
	Forward  map[string]string `json:"forward"`
	Reverse  map[string]string `json:"reverse"`
	Counters map[string]int    `json:"counters"`
	MaxLen   int               `json:"max_len"`
	LastUsed time.Time         `json:"last_used"`
}

func withVaultLock(vaultPath string, fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(vaultPath), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(vaultPath+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()
	return fn()
}

// Save writes all non-expired sessions to the encrypted vault file atomically (0600),
// serialized across goroutines (saveMu) and processes (flock).
func (st *Store) Save() error {
	st.saveMu.Lock()
	defer st.saveMu.Unlock()

	st.mu.Lock()
	if st.persistPath == "" || len(st.persistKey) != 32 {
		st.mu.Unlock()
		return nil
	}
	path := st.persistPath
	key := append([]byte(nil), st.persistKey...)
	now := time.Now()
	st.pruneLocked(now)
	snap := make(map[string]persistedSession, len(st.sessions))
	for id, s := range st.sessions {
		s.mu.RLock()
		if len(s.forward) > 0 {
			fwd := make(map[string]string, len(s.forward))
			for k, v := range s.forward {
				fwd[k] = v
			}
			rev := make(map[string]string, len(s.reverse))
			for k, v := range s.reverse {
				rev[k] = v
			}
			cnt := make(map[string]int, len(s.counters))
			for k, v := range s.counters {
				cnt[k] = v
			}
			snap[id] = persistedSession{
				Forward:  fwd,
				Reverse:  rev,
				Counters: cnt,
				MaxLen:   s.maxTokLen,
				LastUsed: s.lastUsed,
			}
		}
		s.mu.RUnlock()
	}
	st.mu.Unlock()

	plain, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	sealed := gcm.Seal(nonce, nonce, plain, nil)

	return withVaultLock(path, func() error {
		tmp, err := os.CreateTemp(filepath.Dir(path), ".vault-*.tmp")
		if err != nil {
			return err
		}
		tmpName := tmp.Name()
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return err
		}
		if _, err := tmp.Write(sealed); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return err
		}
		if err := tmp.Close(); err != nil {
			_ = os.Remove(tmpName)
			return err
		}
		if err := os.Rename(tmpName, path); err != nil {
			_ = os.Remove(tmpName)
			return err
		}
		if info, err := os.Stat(path); err == nil {
			st.mu.Lock()
			st.lastDiskMtime = info.ModTime()
			st.mu.Unlock()
		}
		return nil
	})
}

func (st *Store) reloadIfNewer() {
	st.mu.Lock()
	path := st.persistPath
	last := st.lastDiskMtime
	st.mu.Unlock()
	if path == "" {
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		return
	}
	if info.ModTime().After(last) {
		_ = st.loadFromDisk()
	}
}

func (st *Store) loadFromDisk() error {
	st.saveMu.Lock()
	defer st.saveMu.Unlock()

	st.mu.Lock()
	path := st.persistPath
	key := append([]byte(nil), st.persistKey...)
	ttl := st.ttl
	fp := st.formatPreserving
	st.mu.Unlock()
	if path == "" || len(key) != 32 {
		return nil
	}
	var sealed []byte
	var mtime time.Time
	err := withVaultLock(path, func() error {
		info, serr := os.Stat(path)
		if serr != nil {
			return serr
		}
		mtime = info.ModTime()
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		sealed = b
		return nil
	})
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	if len(sealed) < gcm.NonceSize() {
		return fmt.Errorf("corrupt vault file")
	}
	nonce, ct := sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return err
	}
	var snap map[string]persistedSession
	if err := json.Unmarshal(plain, &snap); err != nil {
		return err
	}
	now := time.Now()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.lastDiskMtime = mtime
	st.sessions = make(map[string]*Session, len(snap))
	for id, ps := range snap {
		if now.Sub(ps.LastUsed) > ttl {
			continue
		}
		s := newSession(ps.LastUsed)
		s.forward = ps.Forward
		s.reverse = ps.Reverse
		s.counters = ps.Counters
		s.maxTokLen = ps.MaxLen
		s.formatPreserving = fp
		s.onMutate = func() { _ = st.Save() }
		st.sessions[id] = s
	}
	return nil
}

func loadOrCreateKey(keyPath string) ([]byte, error) {
	b, err := os.ReadFile(keyPath)
	if err == nil {
		if len(b) != 32 {
			return nil, fmt.Errorf("invalid vault key length in %s: got %d bytes, expected 32", keyPath, len(b))
		}
		return b, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// Get returns or creates a session by ID, pruning expired sessions opportunistically.
func (st *Store) Get(sessionID string) *Session {
	st.reloadIfNewer()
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
	s.formatPreserving = st.formatPreserving
	if st.persistPath != "" {
		s.onMutate = func() { _ = st.Save() }
	}
	st.sessions[sessionID] = s
	return s
}

// Lookup returns an existing session without creating a new one.
func (st *Store) Lookup(sessionID string) *Session {
	st.reloadIfNewer()
	now := time.Now()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.pruneLocked(now)
	return st.sessions[sessionID]
}

// ActiveSessions returns the count of non-expired sessions.
func (st *Store) ActiveSessions() int {
	st.reloadIfNewer()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.pruneLocked(time.Now())
	return len(st.sessions)
}

// ResolveAll rehydrates tokens in text using the specified session (if non-empty) or
// across all active non-expired sessions in the store.
func (st *Store) ResolveAll(sessionID, text string) string {
	if sessionID != "" {
		if s := st.Lookup(sessionID); s != nil {
			return s.Rehydrate(text)
		}
		return text
	}
	st.mu.Lock()
	st.pruneLocked(time.Now())
	sessions := make([]*Session, 0, len(st.sessions))
	for _, s := range st.sessions {
		sessions = append(sessions, s)
	}
	st.mu.Unlock()
	out := text
	for _, s := range sessions {
		out = s.Rehydrate(out)
	}
	return out
}

// PurgeSession removes a single session from RAM and persists the updated store.
func (st *Store) PurgeSession(sessionID string) bool {
	st.mu.Lock()
	_, existed := st.sessions[sessionID]
	delete(st.sessions, sessionID)
	st.mu.Unlock()
	if existed {
		_ = st.Save()
	}
	return existed
}

// PurgeAll clears all sessions from RAM and persists the empty store.
func (st *Store) PurgeAll() int {
	st.mu.Lock()
	n := len(st.sessions)
	st.sessions = make(map[string]*Session)
	st.mu.Unlock()
	_ = st.Save()
	return n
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

func mintFormatPreserving(category, raw string, n int) string {
	switch strings.ToLower(category) {
	case "pii_contact", "email":
		if strings.Contains(raw, "@") {
			return fmt.Sprintf("contact_%02d@example.com", n)
		}
		digits := 0
		for i := 0; i < len(raw); i++ {
			if raw[i] >= '0' && raw[i] <= '9' {
				digits++
			}
		}
		if digits >= 7 {
			return fmt.Sprintf("+1-555-010-%04d", n%10000)
		}
	case "finance_card":
		// Synthetic Visa-shaped 4000-0000-00XX-XXX<luhn> (100,000 unique cards) that passes Luhn checks
		// and is exempted in ValidPaymentCard to prevent double-redaction.
		prefix := fmt.Sprintf("4000000000%05d", n%100000)
		sum := 0
		alt := true
		for i := len(prefix) - 1; i >= 0; i-- {
			d := int(prefix[i] - '0')
			if alt {
				d *= 2
				if d > 9 {
					d -= 9
				}
			}
			sum += d
			alt = !alt
		}
		check := (10 - (sum % 10)) % 10
		return fmt.Sprintf("4000-0000-00%s-%s%d", prefix[10:12], prefix[12:15], check)
	case "identity":
		// Reserved 900-00-XXXX SSN-shaped placeholder (never issued by SSA).
		digits := 0
		for i := 0; i < len(raw); i++ {
			if raw[i] >= '0' && raw[i] <= '9' {
				digits++
			}
		}
		if digits == 9 {
			return fmt.Sprintf("900-00-%04d", n%10000)
		}
	}
	return ""
}

func normalizeTag(category string) string {
	switch strings.ToLower(category) {
	case "pii_contact", "email":
		return "PII"
	case "entity":
		return "ENT"
	case "person":
		return "PERSON"
	case "org", "organization", "company":
		return "ORG"
	case "product":
		return "PROD"
	case "project":
		return "PROJ"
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
