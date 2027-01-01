package detector

import (
	"crypto/sha256"
	"encoding/base64"
	"io"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Vibherpunk/airlock/internal/config"
)

// Category groups findings for policy decisions.
const (
	CatSecret           = "secret"
	CatSecretHeuristic  = "secret_heuristic"
	CatSecretAssignment = "secret_assignment"
	CatIdentity         = "identity"
	CatFinance          = "finance"
	CatFinanceCard      = "finance_card"
	CatFinanceAccount   = "finance_account"
	CatHealth           = "health"
	CatPIIContact       = "pii_contact"
	CatEntity           = "entity"
	CatPath             = "path"
)

// Finding describes one detected sensitive span in text.
// Value is kept in-memory only for redaction/vaulting and MUST NEVER be written to logs.
type Finding struct {
	RuleID      string
	Category    string
	Start       int // byte offset in original text; -1 for shadow/decoded findings (block-only)
	End         int
	Value       string
	FromShadow  bool // true if matched only after Unicode/URL/base64 decoding
	shadowStart int  // span in shadow text, for dedupe; -1/unset for direct
	shadowEnd   int
}

type regexRule struct {
	id       string
	category string
	re       *regexp.Regexp
	group    int // capture group index; 0 = full match
	validate func(match string, fullContext string) bool
	// validateAt is validate with the match offset inside the context
	// window, for validators whose brakes depend on which occurrence
	// matched (repeated values, overlapping retries).
	validateAt func(match string, fullContext string, matchStart int) bool
	// overlapRetry rescans from one byte past a rejected candidate's
	// start instead of past its end, so a rejected overlapping window
	// (the 4.1-19 inside gpt-4.1-1984-07-19) cannot swallow the real
	// match (1984-07-19) that starts inside it.
	overlapRetry bool
}

// Engine holds compiled deterministic detection rules + user custom entities.
type Engine struct {
	rules          []regexRule
	customEntities []config.CustomEntity
	customMatchers []customEntityMatcher
	sensitivePaths []string

	// Exact-result cache for large strings. Agent harnesses resend the
	// entire conversation history on every turn and retry, so the same
	// multi-hundred-KB strings are scanned repeatedly. Keyed by SHA-256
	// of the text; findings are cloned in and out. Bounded FIFO.
	cacheMu      sync.Mutex
	cache        map[[sha256.Size]byte]scanCacheEntry
	cacheOrder   [][sha256.Size]byte
	cacheBytes   int
	cacheFlights map[[sha256.Size]byte]*scanFlight
	// Global bound on parallel regex workers across all concurrent scans.
	scanSem chan struct{}
}

type scanCacheEntry struct {
	findings []Finding
	size     int
	expires  time.Time
}

type scanFlight struct {
	done     chan struct{}
	findings []Finding
	panicVal any
}

// cloneFindings deep-copies findings so cached values do not pin the
// entire scanned text (Finding.Value is a substring of it).
func cloneFindings(fs []Finding) []Finding {
	if fs == nil {
		return nil
	}
	out := make([]Finding, len(fs))
	for i, f := range fs {
		f.RuleID = strings.Clone(f.RuleID)
		f.Category = strings.Clone(f.Category)
		f.Value = strings.Clone(f.Value)
		out[i] = f
	}
	return out
}

const (
	scanCacheMinBytes = 64
	scanCacheMaxBytes = 64 << 20
	scanCacheMaxItems = 8192
	scanCacheTTL      = 2 * time.Hour
)

// NewEngine compiles all deterministic detectors for secrets, identity, finance, health, and contact PII.
func NewEngine(entities []config.CustomEntity, sensitivePaths []string) *Engine {
	// Sort custom entities longest-first so "Acme Holdings LLC" matches before "Acme".
	ents := make([]config.CustomEntity, 0, len(entities))
	for _, e := range entities {
		if strings.TrimSpace(e.Value) != "" {
			if e.Category == "" {
				e.Category = CatEntity
			}
			if e.Action == "" {
				e.Action = "redact"
			}
			ents = append(ents, e)
		}
	}
	sort.Slice(ents, func(i, j int) bool {
		return len(ents[i].Value) > len(ents[j].Value)
	})

	workers := runtime.GOMAXPROCS(0)
	if workers > 8 {
		workers = 8
	}
	if workers < 1 {
		workers = 1
	}
	eng := &Engine{
		customEntities: ents,
		sensitivePaths: sensitivePaths,
		scanSem:        make(chan struct{}, workers),
	}
	for _, e := range ents {
		if re := customEntitySlugRegexp(e.Value); re != nil {
			eng.customMatchers = append(eng.customMatchers,
				customEntityMatcher{ent: e, re: re})
		}
	}
	rules := make([]regexRule, 0, 64)
	rules = append(rules, secretRules()...)
	rules = append(rules, identityRules()...)
	rules = append(rules, personNameRules()...)
	rules = append(rules, financeRules()...)
	rules = append(rules, healthRules()...)
	rules = append(rules, obfuscationRulesFor(eng)...)
	rules = append(rules, remainingRules()...)
	eng.rules = rules
	return eng
}

// customEntityMatcher is a slug-variant matcher for a multi-word
// custom entity: "Zorblax Holdings" also matches zorblax-holdings,
// zorblax_holdings, zorblax.holdings, zorblax/holdings, the other
// slug separators, and the concatenated/camelCase form
// (zorblaxHoldings), so a configured entity cannot leak through a
// model/type/mime slug or an identifier.
type customEntityMatcher struct {
	ent config.CustomEntity
	re  *regexp.Regexp
}

func customEntitySlugRegexp(value string) *regexp.Regexp {
	tokens := strings.FieldsFunc(value, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r >= 0x80)
	})
	if len(tokens) < 2 {
		return nil
	}
	total := 0
	parts := make([]string, len(tokens))
	for i, tok := range tokens {
		total += len(tok)
		parts[i] = regexp.QuoteMeta(tok)
	}
	if total < 5 {
		return nil
	}
	// Separator run may be empty (concatenated/camelCase identifier).
	sep := `[\s\-_./+:\;|~\\=&#@*,()\[\]{}<>!?%^$` + "`'\"" + `]*`
	re, err := regexp.Compile(`(?i)` + strings.Join(parts, sep))
	if err != nil {
		return nil
	}
	return re
}

// Matches both standard and URL-safe base64 blobs down to 14 data chars + padding (catches encoded SSNs/cards/keys).
var base64BlobRe = regexp.MustCompile(`[A-Za-z0-9+/_-]{14,}={0,2}`)

// maxPercentDecodeDepth bounds repeated %XX shadow decoding (raised
// from 3: quadruple-and-deeper encoding was a live bypass). Each level
// only rescans when decoding changed the text.
const maxPercentDecodeDepth = 8

// Scan returns findings for text, using an exact-result cache and
// singleflight coalescing for large repeated strings (conversation
// history resent every turn). Semantics are identical to scanUncached.
func (e *Engine) Scan(text string) []Finding {
	if len(text) < scanCacheMinBytes {
		return e.scanUncached(text)
	}
	h := sha256.New()
	// DOB/model-date bounds roll with the calendar; a cached result
	// must not outlive the date it was computed on.
	_, _ = io.WriteString(h, dobNow().Format("2006-01-02"))
	_, _ = h.Write([]byte{0})
	_, _ = io.WriteString(h, text)
	var key [sha256.Size]byte
	copy(key[:], h.Sum(nil))
	e.cacheMu.Lock()
	if e.cache == nil {
		e.cache = make(map[[sha256.Size]byte]scanCacheEntry)
		e.cacheFlights = make(map[[sha256.Size]byte]*scanFlight)
	}
	if ent, ok := e.cache[key]; ok && time.Now().Before(ent.expires) {
		out := append([]Finding(nil), ent.findings...)
		e.cacheMu.Unlock()
		return out
	}
	if flight, ok := e.cacheFlights[key]; ok {
		e.cacheMu.Unlock()
		<-flight.done
		if flight.panicVal != nil {
			panic(flight.panicVal)
		}
		return append([]Finding(nil), flight.findings...)
	}
	flight := &scanFlight{done: make(chan struct{})}
	e.cacheFlights[key] = flight
	e.cacheMu.Unlock()

	var findings []Finding
	func() {
		defer func() {
			if r := recover(); r != nil {
				e.cacheMu.Lock()
				flight.panicVal = r
				close(flight.done)
				delete(e.cacheFlights, key)
				e.cacheMu.Unlock()
				panic(r)
			}
		}()
		findings = e.scanUncached(text)
	}()

	size := len(text)
	for _, f := range findings {
		size += len(f.Value) + 64
	}
	e.cacheMu.Lock()
	flight.findings = cloneFindings(findings)
	close(flight.done)
	delete(e.cacheFlights, key)
	cacheable := size <= scanCacheMaxBytes
	for _, f := range findings {
		if f.Category == CatSecret || f.Category == CatSecretHeuristic || f.Category == CatSecretAssignment {
			cacheable = false
			break
		}
	}
	if cacheable {
		// Purge expired entries so TTL bounds retention, not just
		// reuse, and remove any prior entry for this key so byte
		// accounting and FIFO order never double-count.
		now := time.Now()
		kept := e.cacheOrder[:0]
		for _, k := range e.cacheOrder {
			ent, ok := e.cache[k]
			if !ok {
				continue
			}
			if k == key || !now.Before(ent.expires) {
				e.cacheBytes -= ent.size
				delete(e.cache, k)
				continue
			}
			kept = append(kept, k)
		}
		e.cacheOrder = kept
		for len(e.cacheOrder) > 0 && (e.cacheBytes+size > scanCacheMaxBytes || len(e.cacheOrder) >= scanCacheMaxItems) {
			old := e.cacheOrder[0]
			e.cacheOrder = e.cacheOrder[1:]
			if ent, ok := e.cache[old]; ok {
				e.cacheBytes -= ent.size
				delete(e.cache, old)
			}
		}
		e.cache[key] = scanCacheEntry{findings: cloneFindings(findings), size: size, expires: time.Now().Add(scanCacheTTL)}
		e.cacheOrder = append(e.cacheOrder, key)
		e.cacheBytes += size
	}
	e.cacheMu.Unlock()
	return findings
}

// Scan inspects text directly and also inspects normalized, lossy-URL-decoded, and base64-decoded
// shadow copies (composed) to defeat evasion via zero-width chars, fullwidth/math digits, %XX, or base64.
func (e *Engine) scanUncached(text string) []Finding {
	return e.scanUncachedSkip(text, "")
}

// scanUncachedSkip is scanUncached with one rule ID suppressed. The
// hex-decoded rescan suppresses hex_encoded_pii itself (nested hex
// is handled by bounded recursion in decodedTextPIIFor) so the full
// detector can rescan decoded text without unbounded recursion.
func (e *Engine) scanUncachedSkip(text, skipRule string) []Finding {
	return e.scanUncachedSkipSerial(text, skipRule, false)
}

// scanUncachedSkipSerial with serial=true never spawns parallel rule
// workers. Nested rescans (hex-decoded text) run serially: a validator
// executing inside a parallel worker holds a scanSem slot, and a nested
// parallel scan would block acquiring slots its parents hold — a
// permanent deadlock under concurrent large requests.
func (e *Engine) scanUncachedSkipSerial(text, skipRule string, serial bool) []Finding {
	if text == "" {
		return nil
	}
	var out []Finding

	// 1. Direct scan on original text (preserves exact byte offsets for redaction).
	out = append(out, e.scanRawSkipSerial(text, false, skipRule, serial)...)

	// Shadow duplicates of a directly visible finding are not evasion:
	// shadow passes rescan a transformed copy of this same string.
	// Occurrence is the unit of counting; category is the unit of
	// action (see resolveShadowExcess). Passes are collected, never
	// counted cumulatively.
	var shadowPasses [][]Finding
	direct := append([]Finding(nil), out...)

	// 2. Shadow scan on Unicode-normalized text if normalization changed anything.
	norm := NormalizeForScan(text)
	if norm != text {
		shadowPasses = append(shadowPasses, e.scanRawSkipSerial(norm, true, skipRule, serial))
	}

	// 3. Shadow scan on lossy %XX-decoded text (won't abort on stray "100%").
	// Repeated decoding defeats nested encoding
	// (Jane%2520Public -> Jane%20Public -> Jane Public, and deeper
	// %252525... stacks); bounded at maxPercentDecodeDepth so a
	// percent-bomb cannot force unbounded rescans. Encoding nested
	// deeper than the bound is a documented residual.
	urlDec := norm
	for depth := 0; depth < maxPercentDecodeDepth; depth++ {
		next := LossyPercentDecode(urlDec)
		if next == urlDec {
			break
		}
		urlDec = next
		shadowPasses = append(shadowPasses, e.scanRawSkipSerial(urlDec, true, skipRule, serial))
	}

	out = append(out, resolveShadowExcess(direct, shadowPasses)...)

	// 4. Shadow scan inside embedded base64 blobs (including inside
	// URL-decoded form), recursing into nested encodings so a
	// double-encoded email/name/secret is caught at depth 2-3.
	seenBlobs := map[string]bool{}
	var scanB64 func(src string, depth int)
	scanB64 = func(src string, depth int) {
		for _, blob := range base64BlobRe.FindAllString(src, -1) {
			if seenBlobs[blob] {
				continue
			}
			seenBlobs[blob] = true
			// For very large blobs (> 64 KiB), scan head + tail chunks so large files can't hide secrets.
			chunks := []string{blob}
			if len(blob) > 65536 {
				chunks = []string{blob[:65536], blob[len(blob)-65536:]}
			}
			for _, c := range chunks {
				decoded, ok := tryDecodeBase64(c)
				if !ok || !isMostlyPrintable(decoded) {
					continue
				}
				// Compose normalization + percent-decoding (repeated,
				// for double-encoded payloads) on decoded base64 too.
				cand := NormalizeForScan(decoded)
				for depth := 0; depth < maxPercentDecodeDepth; depth++ {
					next := LossyPercentDecode(cand)
					if next == cand {
						break
					}
					cand = next
				}
				for _, f := range e.scanRawSkipSerial(cand, true, skipRule, serial) {
					// Every policy category counts in decoded form, not
					// just secret/identity/finance/health: a base64
					// person name or email is the same leak as plaintext.
					// Shadow findings carry no span, so the walker
					// whole-value redacts (or diverts/blocks per policy)
					// instead of leaving a decodable suffix. Categories
					// outside the caller's sets are ignored downstream.
					switch f.Category {
					case CatSecret, CatSecretHeuristic, CatSecretAssignment,
						CatIdentity, CatFinance, CatFinanceCard, CatFinanceAccount,
						CatHealth, CatPIIContact, CatEntity, CatPath,
						"person", "org", "address", "product", "project":
						f.RuleID = strings.Repeat("b64:", depth) + f.RuleID
						out = append(out, f)
					}
				}
				if depth < 3 {
					scanB64(cand, depth+1)
				}
			}
		}
	}
	for _, src := range []string{text, urlDec} {
		scanB64(src, 1)
	}

	return out
}

func (e *Engine) scanRawSkip(text string, shadow bool, skipRule string) []Finding {
	return e.scanRawSkipSerial(text, shadow, skipRule, false)
}

func (e *Engine) scanRawSkipSerial(text string, shadow bool, skipRule string, serial bool) []Finding {
	var findings []Finding
	lowerText := ""
	if len(e.customEntities) > 0 {
		lowerText = strings.ToLower(text)
	}

	// Custom entities: case-insensitive for entities >= 4 chars (preserves exact offsets when ASCII byte lengths match).
	for _, ent := range e.customEntities {
		needle := ent.Value
		searchIn := text
		useLower := len(needle) >= 4 && len(lowerText) == len(text)
		if useLower {
			needle = strings.ToLower(needle)
			searchIn = lowerText
		}
		offset := 0
		for {
			idx := strings.Index(searchIn[offset:], needle)
			if idx < 0 {
				break
			}
			absStart := offset + idx
			absEnd := absStart + len(needle)
			if absEnd <= len(text) && isSafeEntityBoundary(text, absStart, absEnd) {
				matchedVal := text[absStart:absEnd]
				if !strings.Contains(matchedVal, "AIRLOCK_") {
					cat := ent.Category
					if ent.Action == "block" {
						cat = CatIdentity
					}
					f := Finding{
						RuleID:     "custom_entity:" + ent.Category,
						Category:   cat,
						Start:      absStart,
						End:        absEnd,
						Value:      matchedVal,
						FromShadow: shadow,
					}
					if shadow {
						f.shadowStart, f.shadowEnd = f.Start, f.End
						f.Start, f.End = -1, -1
					}
					findings = append(findings, f)
				}
			}
			offset = absEnd
		}
	}

	// Custom entities in slug form (zorblax-holdings for a configured
	// "Zorblax Holdings"): same category/action as the literal match,
	// boundary-checked so a glued identifier prefix does not match.
	for _, m := range e.customMatchers {
		for _, loc := range m.re.FindAllStringIndex(text, -1) {
			absStart, absEnd := loc[0], loc[1]
			if absEnd <= absStart || !isSafeEntityBoundary(text, absStart, absEnd) {
				continue
			}
			matchedVal := text[absStart:absEnd]
			if strings.Contains(matchedVal, "AIRLOCK_") {
				continue
			}
			cat := m.ent.Category
			if m.ent.Action == "block" {
				cat = CatIdentity
			}
			f := Finding{
				RuleID:     "custom_entity:" + m.ent.Category,
				Category:   cat,
				Start:      absStart,
				End:        absEnd,
				Value:      matchedVal,
				FromShadow: shadow,
			}
			if shadow {
				f.shadowStart, f.shadowEnd = f.Start, f.End
				f.Start, f.End = -1, -1
			}
			findings = append(findings, f)
		}
	}

	// Regex rules. Each rule is independent and regexp is safe for
	// concurrent use; for large texts run rules across cores. Results are
	// collected per-rule and appended in rule order, so findings order is
	// identical to the serial scan. RE2 is linear-time (no backtracking);
	// the cost is 65 rules x text size x shadow copies, hence parallel.
	scanRule := func(rule regexRule) []Finding {
		if rule.id == skipRule {
			return nil
		}
		var out []Finding
		emit := func(start, end int) bool {
			val := text[start:end]
			if strings.Contains(val, "AIRLOCK_") {
				return false
			}
			// Overlap-retry rescans slice the text, so a candidate at
			// the slice head can look start-anchored while actually
			// sitting inside a longer digit run in the original.
			if rule.overlapRetry && start > 0 &&
				text[start-1] >= '0' && text[start-1] <= '9' {
				return false
			}
			if rule.validate != nil || rule.validateAt != nil {
				ctxStart := start - 160
				if ctxStart < 0 {
					ctxStart = 0
				}
				ctxEnd := end + 160
				if ctxEnd > len(text) {
					ctxEnd = len(text)
				}
				ctx := text[ctxStart:ctxEnd]
				if rule.validateAt != nil {
					if !rule.validateAt(val, ctx, start-ctxStart) {
						return false
					}
				} else if !rule.validate(val, ctx) {
					return false
				}
			}
			f := Finding{
				RuleID:     rule.id,
				Category:   rule.category,
				Start:      start,
				End:        end,
				Value:      val,
				FromShadow: shadow,
			}
			if shadow {
				f.shadowStart, f.shadowEnd = f.Start, f.End
				f.Start, f.End = -1, -1
			}
			out = append(out, f)
			return true
		}
		if rule.overlapRetry {
			pos := 0
			for pos <= len(text) {
				loc := rule.re.FindStringSubmatchIndex(text[pos:])
				if loc == nil {
					break
				}
				g := rule.group
				if g*2+1 >= len(loc) || loc[g*2] < 0 {
					pos += loc[1] + 1
					continue
				}
				start, end := pos+loc[g*2], pos+loc[g*2+1]
				if emit(start, end) {
					next := pos + loc[1]
					if next <= pos {
						next = pos + 1
					}
					pos = next
				} else {
					// Rejected candidate: retry overlapping, one
					// byte past its start, so a real match that
					// begins inside it is still found.
					pos = start + 1
				}
			}
			return out
		}
		locs := rule.re.FindAllStringSubmatchIndex(text, -1)
		for _, loc := range locs {
			g := rule.group
			if g*2+1 >= len(loc) || loc[g*2] < 0 {
				continue
			}
			emit(loc[g*2], loc[g*2+1])
		}
		return out
	}
	if !serial && len(text) >= 32768 && len(e.rules) > 1 {
		perRule := make([][]Finding, len(e.rules))
		workers := runtime.GOMAXPROCS(0)
		if workers > 8 {
			workers = 8
		}
		if workers > len(e.rules) {
			workers = len(e.rules)
		}
		jobs := make(chan int)
		var wg sync.WaitGroup
		panics := make([]any, len(e.rules))
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range jobs {
					func(i int) {
						if e.scanSem != nil {
							e.scanSem <- struct{}{}
							defer func() { <-e.scanSem }()
						}
						defer func() {
							if r := recover(); r != nil {
								panics[i] = r
							}
						}()
						perRule[i] = scanRule(e.rules[i])
					}(i)
				}
			}()
		}
		for i := range e.rules {
			jobs <- i
		}
		close(jobs)
		wg.Wait()
		for _, r := range panics {
			if r != nil {
				panic(r)
			}
		}
		for _, fs := range perRule {
			findings = append(findings, fs...)
		}
	} else {
		for _, rule := range e.rules {
			findings = append(findings, scanRule(rule)...)
		}
	}

	findings = append(findings, scanRemaining(text, shadow)...)
	findings = append(findings, scanSlugNames(text, shadow)...)

	// Sensitive local file paths: honor ALL configured paths (including .gnupg/ and user additions)
	// and scan ALL occurrences in text.
	for _, sp := range e.sensitivePaths {
		if sp == "" {
			continue
		}
		for _, prefix := range []string{"/", "~/", "\\"} {
			needle := prefix + sp
			offset := 0
			for {
				idx := strings.Index(text[offset:], needle)
				if idx < 0 {
					break
				}
				absStart := offset + idx
				absEnd := absStart + len(needle)
				f := Finding{
					RuleID:     "sensitive_path",
					Category:   CatPath,
					Start:      absStart,
					End:        absEnd,
					Value:      needle,
					FromShadow: shadow,
				}
				if shadow {
					f.shadowStart, f.shadowEnd = f.Start, f.End
					f.Start, f.End = -1, -1
				}
				findings = append(findings, f)
				offset = absEnd
			}
		}
	}

	// Dedupe exact direct spans (token scan + regex rules overlap).
	seen := make(map[string]bool, len(findings))
	deduped := findings[:0]
	for _, f := range findings {
		if !f.FromShadow && f.Start >= 0 {
			k := f.Category + "|" + strconv.Itoa(f.Start) + "|" + strconv.Itoa(f.End)
			if seen[k] {
				continue
			}
			seen[k] = true
		}
		if f.FromShadow {
			// Overlapping rule variants for one shadow span collapse
			// to one finding, mirroring direct dedupe; otherwise a
			// visible value re-matched in a shadow copy leaks past
			// the per-value shadow count as a whole-value redaction.
			k := "shadow|" + f.Category + "|" + strconv.Itoa(f.shadowStart) + "|" + strconv.Itoa(f.shadowEnd) + "|" + strings.ToLower(f.Value)
			if seen[k] {
				continue
			}
			seen[k] = true
		}
		deduped = append(deduped, f)
	}
	return deduped
}

// MergeNonOverlappingSpans merges overlapping direct findings into unified intervals [Start, maxEnd]
// so neither head nor tail of partially overlapping PII/entities can ever leak unredacted.
// Shadow findings (Start < 0) are excluded.
func MergeNonOverlappingSpans(findings []Finding, sourceText string) []Finding {
	direct := make([]Finding, 0, len(findings))
	for _, f := range findings {
		if !f.FromShadow && f.Start >= 0 && f.End > f.Start && f.End <= len(sourceText) {
			direct = append(direct, f)
		}
	}
	if len(direct) <= 1 {
		return direct
	}
	sort.Slice(direct, func(i, j int) bool {
		if direct[i].Start != direct[j].Start {
			return direct[i].Start < direct[j].Start
		}
		return (direct[i].End - direct[i].Start) > (direct[j].End - direct[j].Start)
	})

	merged := make([]Finding, 0, len(direct))
	for _, f := range direct {
		if len(merged) == 0 {
			merged = append(merged, f)
			continue
		}
		last := &merged[len(merged)-1]
		if f.Start < last.End {
			// True interval union: extend End so no head/tail leaks.
			if f.End > last.End {
				last.End = f.End
				last.Value = sourceText[last.Start:last.End]
			}
			continue
		}
		merged = append(merged, f)
	}
	return merged
}

func isSafeEntityBoundary(text string, start, end int) bool {
	if start > 0 && isWordByte(text[start-1]) && isWordByte(text[start]) {
		return false
	}
	if end < len(text) && isWordByte(text[end-1]) && isWordByte(text[end]) {
		return false
	}
	return true
}

func isWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func tryDecodeBase64(s string) (string, bool) {
	padded := s
	if rem := len(padded) % 4; rem != 0 {
		padded += strings.Repeat("=", 4-rem)
	}
	if b, err := base64.StdEncoding.DecodeString(padded); err == nil && len(b) > 0 {
		return string(b), true
	}
	if b, err := base64.URLEncoding.DecodeString(padded); err == nil && len(b) > 0 {
		return string(b), true
	}
	return "", false
}

func isMostlyPrintable(s string) bool {
	if len(s) == 0 || !utf8.ValidString(s) {
		return false
	}
	total, printable := 0, 0
	for _, r := range s {
		total++
		if (r >= 32 && r != 127) || r == '\n' || r == '\r' || r == '\t' {
			printable++
		}
	}
	return total > 0 && float64(printable)/float64(total) >= 0.85
}

var knownAuditKeysOnce sync.Once
var knownAuditKeys map[string]bool

// KnownAuditKeys returns the strict allowlist of rule IDs and category
// names that may appear verbatim in audit-log count maps. Anything else
// (a client-controlled slug that reached a counts map) must be hashed by
// the caller. Built from the live rule registry so new rules are
// allowlisted automatically; scan-only and walker rule IDs are listed
// explicitly.
func KnownAuditKeys() map[string]bool {
	knownAuditKeysOnce.Do(func() {
		m := map[string]bool{}
		for _, rules := range [][]regexRule{
			secretRules(), identityRules(), personNameRules(), financeRules(),
			healthRules(), obfuscationRules(), remainingRules(),
		} {
			for _, r := range rules {
				m[r.id] = true
				m[r.category] = true
			}
		}
		for _, k := range []string{
			CatSecret, CatSecretHeuristic, CatSecretAssignment, CatIdentity,
			CatFinance, CatFinanceCard, CatFinanceAccount, CatHealth,
			CatPIIContact, CatEntity, CatPath,
			"person", "org", "address", "product", "project",
			"sensitive_path", "name_lowercase_pair_scan",
			"name_initial_rare_scan", "ipv4_bare_scan",
			"reidentification_scan", "opaque_jwt_dropped",
			"vaulted_value_in_readonly", "__other__",
			"name_slug_pair_scan", "mime_type_not_allowlisted",
			"type_slug_not_allowlisted", "mac_nosep",
			"unknown_vocab_passed_mime", "unknown_vocab_passed_type",
			"unknown_vocab_passed_model", "unknown_vocab_passed_other",
			"data_uri_undecodable", "binary_payload_undecodable",
		} {
			m[k] = true
		}
		knownAuditKeys = m
	})
	return knownAuditKeys
}
