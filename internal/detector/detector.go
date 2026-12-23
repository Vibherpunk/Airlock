package detector

import (
	"encoding/base64"
	"regexp"
	"sort"
	"strings"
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
	RuleID     string
	Category   string
	Start      int // byte offset in original text; -1 for shadow/decoded findings (block-only)
	End        int
	Value      string
	FromShadow bool // true if matched only after Unicode/URL/base64 decoding
}

type regexRule struct {
	id       string
	category string
	re       *regexp.Regexp
	group    int // capture group index; 0 = full match
	validate func(match string, fullContext string) bool
}

// Engine holds compiled deterministic detection rules + user custom entities.
type Engine struct {
	rules          []regexRule
	customEntities []config.CustomEntity
	sensitivePaths []string
}

// NewEngine compiles all deterministic detectors for secrets, identity, finance, health, and contact PII.
func NewEngine(entities []config.CustomEntity, sensitivePaths []string) *Engine {
	rules := make([]regexRule, 0, 64)
	rules = append(rules, secretRules()...)
	rules = append(rules, identityRules()...)
	rules = append(rules, personNameRules()...)
	rules = append(rules, financeRules()...)
	rules = append(rules, healthRules()...)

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

	return &Engine{
		rules:          rules,
		customEntities: ents,
		sensitivePaths: sensitivePaths,
	}
}

// Matches both standard and URL-safe base64 blobs down to 14 data chars + padding (catches encoded SSNs/cards/keys).
var base64BlobRe = regexp.MustCompile(`[A-Za-z0-9+/_-]{14,}={0,2}`)

// Scan inspects text directly and also inspects normalized, lossy-URL-decoded, and base64-decoded
// shadow copies (composed) to defeat evasion via zero-width chars, fullwidth/math digits, %XX, or base64.
func (e *Engine) Scan(text string) []Finding {
	if text == "" {
		return nil
	}
	var out []Finding

	// 1. Direct scan on original text (preserves exact byte offsets for redaction).
	out = append(out, e.scanRaw(text, false)...)

	// Shadow duplicates of a directly visible finding are not evasion: the
	// shadow passes rescan a transformed copy of this same string, so when
	// normalization changed an unrelated character (e.g. an em-dash elsewhere
	// in the text), a plainly visible value is matched again and would fail
	// closed. Drop shadow findings per (rule, value) up to the count found
	// directly; any excess means a hidden extra instance and still blocks.
	directCount := make(map[string]int, len(out))
	for _, f := range out {
		directCount[f.RuleID+"\x00"+f.Value]++
	}
	shadowSeen := make(map[string]int)
	appendShadow := func(fs []Finding) {
		for _, f := range fs {
			k := f.RuleID + "\x00" + f.Value
			shadowSeen[k]++
			if shadowSeen[k] <= directCount[k] {
				continue
			}
			out = append(out, f)
		}
	}

	// 2. Shadow scan on Unicode-normalized text if normalization changed anything.
	norm := NormalizeForScan(text)
	if norm != text {
		appendShadow(e.scanRaw(norm, true))
	}

	// 3. Shadow scan on lossy %XX-decoded text (won't abort on stray "100%").
	urlDec := LossyPercentDecode(norm)
	if urlDec != norm {
		appendShadow(e.scanRaw(urlDec, true))
	}

	// 4. Shadow scan inside embedded base64 blobs (including inside URL-decoded form) for hard-block classes.
	seenBlobs := map[string]bool{}
	for _, src := range []string{text, urlDec} {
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
				// Compose normalization + percent-decoding on decoded base64 too.
				cand := LossyPercentDecode(NormalizeForScan(decoded))
				for _, f := range e.scanRaw(cand, true) {
					if f.Category == CatSecret || f.Category == CatIdentity || f.Category == CatFinance || f.Category == CatHealth {
						f.RuleID = "b64:" + f.RuleID
						out = append(out, f)
					}
				}
			}
		}
	}

	return out
}

func (e *Engine) scanRaw(text string, shadow bool) []Finding {
	var findings []Finding
	lowerText := strings.ToLower(text)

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
						f.Start, f.End = -1, -1
					}
					findings = append(findings, f)
				}
			}
			offset = absEnd
		}
	}

	// Regex rules.
	for _, rule := range e.rules {
		locs := rule.re.FindAllStringSubmatchIndex(text, -1)
		for _, loc := range locs {
			g := rule.group
			if g*2+1 >= len(loc) || loc[g*2] < 0 {
				continue
			}
			start, end := loc[g*2], loc[g*2+1]
			val := text[start:end]
			// Skip already-minted Airlock placeholders (or spans containing one, to prevent nested tokens).
			if strings.Contains(val, "AIRLOCK_") {
				continue
			}
			if rule.validate != nil {
				ctxStart := start - 160
				if ctxStart < 0 {
					ctxStart = 0
				}
				ctxEnd := end + 160
				if ctxEnd > len(text) {
					ctxEnd = len(text)
				}
				if !rule.validate(val, text[ctxStart:ctxEnd]) {
					continue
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
				f.Start, f.End = -1, -1
			}
			findings = append(findings, f)
		}
	}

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
					f.Start, f.End = -1, -1
				}
				findings = append(findings, f)
				offset = absEnd
			}
		}
	}

	return findings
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
