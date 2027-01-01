package detector

import (
	_ "embed"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// Remaining-limits rules (2026-12-31): bare lowercase names in sentence
// position, bare IPv4/IPv6/MAC/UUID, reidentification variants.
// Name pairs and IPv4 windows are scanned token-by-token (scanRemaining)
// because regex FindAll consumes non-overlapping bigrams: a rejected pair
// ("the zeb") orphans the surname in "the zeb quuxworth". Masking is
// reversible via the vault; these spans redact, they do not hard-block.
func remainingRules() []regexRule {
	return []regexRule{
		// Bare IPv6, bounded repetitions (unbounded colon chains were a
		// quadratic DoS: 64KB of "a:" took 2.45s). Validator requires a
		// digit and >=2 groups so Rust/C++ paths (abc::def, a::b) pass.
		{id: "ipv6_bare", category: CatIdentity, group: 0,
			re: regexp.MustCompile(`\b[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6}::(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6})?|::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b`),
			validate: func(m, _ string) bool {
				if !strings.ContainsAny(m, "0123456789") {
					return false
				}
				ip := net.ParseIP(m)
				if ip == nil || !strings.Contains(m, ":") {
					return false
				}
				return !ip.IsLoopback() && !ip.IsUnspecified()
			}},
		{id: "reidentification_one_of_numeric", category: CatIdentity, group: 0,
			re: regexp.MustCompile(`(?i)\b(?:one|1)\s+(?:of|among|in)\s+(?:the\s+)?(?:\d+|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve)(?:\s+[a-z]+){1,3}(?:\s+(?:at|in|on|of|within|from)\s+[A-Z][a-z]+)?|\b1\s*/\s*\d+(?:\s+[a-z]+){1,3}|\b(?:exactly|just) (?:one|1)(?:\s+[a-z]+){1,3}(?:\s+(?:at|in|on|of|within|from)\s+[A-Z][a-z]+)?`),
			validate: func(m, _ string) bool {
				f := strings.Fields(strings.ToLower(m))
				// Head is the last content word before any anchor
				// preposition; a non-person modifier (server leader,
				// 12 chapters) brakes generic agentive heads.
				head := ""
				for _, w := range f {
					if anchorPreps[w] && head != "" {
						break
					}
					if functionWords[w] || numberWords[w] || w == "exactly" || w == "just" ||
						w == "of" || w == "among" || w == "in" || w == "the" ||
						(w[0] >= '0' && w[0] <= '9') {
						continue
					}
					head = w
				}
				if head == "" || !isPersonHead(head) {
					return false
				}
				if !roleNouns[pluralFold(head)] && !kinshipHeads[pluralFold(head)] {
					for _, w := range f {
						if w != head && nonPersonHeads[pluralFold(w)] {
							return false
						}
					}
				}
				return true
			}},
		// Bare MAC; broadcast/zero exempt. Colon, hyphen, and dotted
		// (Cisco aabb.ccdd.eeff) forms.
		{id: "mac_bare", category: CatIdentity, group: 0,
			re: regexp.MustCompile(`\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b`),
			validate: func(m, _ string) bool {
				l := strings.ToLower(m)
				return l != "ff:ff:ff:ff:ff:ff" && l != "00:00:00:00:00:00"
			}},
		{id: "mac_hyphen", category: CatIdentity, group: 0,
			re: regexp.MustCompile(`\b(?:[0-9a-fA-F]{2}-){5}[0-9a-fA-F]{2}\b`),
			validate: func(m, _ string) bool {
				l := strings.ToLower(m)
				return l != "ff-ff-ff-ff-ff-ff" && l != "00-00-00-00-00-00"
			}},
		{id: "mac_dotted", category: CatIdentity, group: 0,
			re: regexp.MustCompile(`\b[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\b`),
			validate: func(m, _ string) bool {
				l := strings.ToLower(m)
				return l != "ffff.ffff.ffff" && l != "0000.0000.0000"
			}},
		// Unhyphenated UUID (32 hex). Gated on UUID structure — version
		// nibble 1-8 (v6/v7/v8 included) at position 12 and variant 8/9/a/b at position 16 —
		// or an explicit uuid/guid label, so bare MD5 hashes in code
		// (the common 32-hex shape) do not mask. Nil UUID exempt.
		{id: "uuid_unhyphenated", category: CatIdentity, group: 0,
			re: regexp.MustCompile(`\b[0-9a-fA-F]{32}\b`),
			validate: func(m, ctx string) bool {
				if strings.Trim(m, "0") == "" {
					return false
				}
				l := strings.ToLower(m)
				if l[12] >= '1' && l[12] <= '8' && strings.ContainsRune("89ab", rune(l[16])) {
					return true
				}
				cl := strings.ToLower(ctx)
				return strings.Contains(cl, "uuid") || strings.Contains(cl, "guid")
			}},
		// IPv4 with hex octets: 0xcb.0.113.77 (any mix, at least one hex).
		{id: "ipv4_hex_octet", category: CatIdentity, group: 0,
			re: regexp.MustCompile(`\b(?:0[xX][0-9a-fA-F]{1,2}|\d{1,3})(?:\.(?:0[xX][0-9a-fA-F]{1,2}|\d{1,3})){3}\b`),
			validate: func(m, _ string) bool {
				if !strings.ContainsAny(m, "xX") {
					return false // plain quad is ipv4_bare_scan's job
				}
				for _, part := range strings.Split(m, ".") {
					n, err := strconv.ParseInt(part, 0, 32)
					if err != nil || n > 255 {
						return false
					}
				}
				return m != "0x0.0.0.0"
			}},
		// MAC with space separators: aa bb cc dd ee ff. Numeric-only
		// pairs need a MAC label in context (prose number lists).
		{id: "mac_space", category: CatIdentity, group: 0,
			re: regexp.MustCompile(`\b(?:[0-9a-fA-F]{2}[ \t]){5}[0-9a-fA-F]{2}\b`),
			validate: func(m, ctx string) bool {
				l := strings.ToLower(m)
				if l == "ff ff ff ff ff ff" || l == "00 00 00 00 00 00" {
					return false
				}
				return strings.ContainsAny(l, "abcdef") || macCtxRe.MatchString(ctx)
			}},
		// MAC with no separator: superseded by the offset-aware
		// scanMacNosep in scanRemaining (the commit/container/image/
		// build/etag/md5/snapshot brake applies only when the label
		// is ADJACENT to the value, which a context-window validator
		// cannot judge per occurrence). Kept registered for rule-ID
		// stability; never fires.
		{id: "mac_nosep", category: CatIdentity, group: 0,
			re:       regexp.MustCompile(`\b[0-9a-fA-F]{12}\b`),
			validate: func(m, ctx string) bool { return false }},
		// Single-integer IPv4, hex form: ip 0x7f000001. Context-gated
		// (bare 0x........ is a common code constant).
		{id: "ipv4_single_int_hex", category: CatIdentity, group: 0,
			re: regexp.MustCompile(`\b0[xX][0-9a-fA-F]{8}\b`),
			validate: func(m, ctx string) bool {
				return ipCtxRe.MatchString(ctx) && !strings.EqualFold(m, "0x00000000") &&
					!strings.EqualFold(m, "0xffffffff")
			}},
		// Single-integer IPv4, decimal form: address 2130706433.
		// Context-gated (bare 10-digit numbers are phones/orders).
		{id: "ipv4_single_int_dec", category: CatIdentity, group: 1,
			re: regexp.MustCompile(`(?:^|[^0-9])(\d{8,10})(?:$|[^0-9])`),
			validate: func(m, ctx string) bool {
				if !ipCtxRe.MatchString(ctx) {
					return false
				}
				n, err := strconv.ParseUint(m, 10, 64)
				return err == nil && n > 0 && n < 4294967295
			}},
		// Short IPv4: ip 127.1, host 192.168.1. Context-gated (bare
		// dotted decimals are versions/amounts).
		{id: "ipv4_short", category: CatIdentity, group: 1,
			re: regexp.MustCompile(`(?:^|[^0-9.])(\d{1,3}\.\d{1,7}|\d{1,3}\.\d{1,3}\.\d{1,5})(?:$|[^0-9.])`),
			validate: func(m, ctx string) bool {
				if !ipCtxRe.MatchString(ctx) {
					return false
				}
				parts := strings.Split(m, ".")
				for i, part := range parts {
					n, err := strconv.Atoi(part)
					if err != nil {
						return false
					}
					if i < len(parts)-1 {
						if n > 255 {
							return false
						}
					} else {
						// Last part spans the remaining octets.
						max := 1
						for k := 0; k < 4-len(parts)+1; k++ {
							max *= 256
						}
						if n >= max {
							return false
						}
					}
				}
				return m != "0.0" && m != "0.0.0"
			}},
	}
}

var macCtxRe = regexp.MustCompile(`(?i)\b(?:mac|ethernet|hwaddr|bssid|physical\s+address|hardware\s+address)\b`)

// commitCtxRe brakes mac_nosep for short git SHAs and other VCS/object
// hashes named in the immediately preceding context.
var commitCtxRe = regexp.MustCompile(`(?i)\b(?:commit|git|sha(?:-?\d+)?|hash|revision|rev|blob|tree|object|checksum|digest|fingerprint|cherry-pick)\b`)

// ipCtxRe gates single-integer/short IPv4 forms: an IP-ish label or URL
// scheme must appear in the surrounding context window.
var ipCtxRe = regexp.MustCompile(`(?i)\b(?:ip|ipv4|address|host|hostname|loopback|localhost|inet|ping|endpoint|url|https?)\b`)

// --- token scans (overlapping pairs / windows) ---------------------------

type wordTok struct {
	start, end int
	lower      string
}

func tokenizeWords(text string) []wordTok {
	var toks []wordTok
	start := -1
	for i, r := range text {
		if unicode.IsLetter(r) || (start >= 0 && (r == '\'' || r == '’' || r == '-')) {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			toks = append(toks, wordTok{start, i, lowerWord(text[start:i])})
			start = -1
		}
	}
	if start >= 0 {
		toks = append(toks, wordTok{start, len(text), lowerWord(text[start:])})
	}
	return toks
}

// lowerWord is normalizeNameWord with an allocation-free ASCII fast path
// (the common case in large histories; token scan runs per word).
func lowerWord(w string) string {
	for i := 0; i < len(w); i++ {
		if w[i] < 'a' || w[i] > 'z' {
			return normalizeNameWord(w)
		}
	}
	return w
}

// adjacent: horizontal whitespace run (incl NBSP/em-space) or a single
// newline with optional padding. Blank line does not join.
func adjacent(text string, a, b wordTok) bool {
	sep := text[a.end:b.start]
	if sep == "" {
		return false
	}
	newlines := 0
	for _, r := range sep {
		switch {
		case r == '\n':
			newlines++
		case r == ' ' || r == '\t' || r == '\r' || unicode.Is(unicode.Zs, r):
		default:
			return false
		}
	}
	return newlines <= 1
}

// fileExts are filename extensions that must not pair with a following
// word as a person name when dot-glued to a filename.
var fileExts = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields("gz tar zip bz2 xz 7z pdf doc docx xls xlsx ppt pptx txt md csv json xml html htm png jpg jpeg gif svg webp avif heic heif mp3 mp4 wav mov avi mkv exe dll so dylib bin dat log tmp bak sql db sqlite parquet feather pickle pkl npy npz wasm jar war ear class py js ts go rs java c cpp h sh yml yaml toml ini cfg conf env pem key crt cer p12 gpg asc sig torrent iso img dmg pkg deb rpm msi apk ipa epub mobi azw3 chm djvu ps eps ai psd sketch fig blend obj stl glb gltf fbx dwg dxf step stp iges") {
		m[w] = true
	}
	return m
}()

var shortGiven = map[string]bool{
	"al": true, "jo": true, "ed": true, "bo": true, "amy": true, "ann": true,
	"ben": true, "sam": true, "tom": true, "tim": true, "jim": true, "joe": true,
	"bob": true, "rob": true, "dan": true, "don": true, "ron": true, "ken": true,
	"lee": true, "kim": true, "pat": true, "sue": true, "meg": true, "liz": true,
	"jan": true, "kay": true, "fay": true, "mae": true, "ida": true, "eva": true,
	"ada": true, "mia": true, "ava": true, "leo": true, "max": true, "rex": true,
	"guy": true, "jay": true, "ray": true, "roy": true, "ned": true, "ted": true,
	"wes": true, "hal": true, "cal": true, "sal": true, "val": true, "mel": true,
}

var shortSurnames = map[string]bool{
	"ng": true, "li": true, "lu": true, "wu": true, "xu": true, "ho": true,
	"hu": true, "yu": true, "he": true, "ma": true, "mo": true, "su": true,
	"kim": true, "lee": true, "park": true, "cho": true, "han": true,
	"brown": true, "green": true, "white": true, "black": true, "stone": true,
	"wood": true, "field": true, "brook": true, "banks": true, "wells": true,
	"young": true, "king": true, "hall": true, "hill": true, "ford": true,
	"reed": true, "cole": true, "page": true, "ward": true, "ross": true,
	"bell": true, "hopper": true, "twain": true, "bond": true, "gates": true, "potter": true, "gray": true, "grey": true, "snow": true, "frost": true,
}

var techStop = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields("api json xml sql css html http https tcp udp dns tls ssh ftp smtp regex yaml toml csv pdf png jpg gif svg mp4 wav zip tar gzip sdk url uri vm max retries jitter flexbox layout join condition response payload measured exceeded recorded height increased oak dam na webhook refactor kubernetes microservice codebase websocket goroutine dataclass golang deno supabase fastify zipper pouch widget gadget thing things stuff openxmlformats officedocument wordprocessingml spreadsheetml presentationml opendocument macroenabled etag checksum digest fingerprint snapshot container manifest docker oci kubernetes null true false void int str bool func return import package class struct interface enum async await const static protected override virtual abstract final sealed internal extern unsafe volatile transient synchronized native throws extends implements instanceof typeof sizeof") {
		m[w] = true
	}
	return m
}()

//go:embed words.txt
var dictWordsRaw string

var dictWords = strings.Fields(dictWordsRaw)

// inDictionary: Webster's Second lowercase wordlist (copyright lapsed,
// see /usr/share/dict/README provenance), stemmed lookup.
func inDictionary(w string) bool {
	if commonProseWords[w] || nonNameWords[w] {
		return true
	}
	cands := []string{w}
	for _, suf := range []string{"ing", "ed", "es", "s"} {
		if strings.HasSuffix(w, suf) && len(w) > len(suf)+2 {
			cands = append(cands, strings.TrimSuffix(w, suf))
		}
	}
	if strings.HasSuffix(w, "ies") {
		cands = append(cands, strings.TrimSuffix(w, "ies")+"y")
	}
	for _, c := range cands {
		i := sort.SearchStrings(dictWords, c)
		if i < len(dictWords) && dictWords[i] == c {
			return true
		}
	}
	return false
}

var functionWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields("the a an at in on of to for from with by among within into onto upon over under after before between through during about against along across behind beyond plus except but and or nor so yet as if than then when while where which who whom whose what this that these those i you he she it we they me him her us them my your his its our their mine yours ours theirs am is are was were be been being have has had do does did will would shall should can could may might must not no yes very just also only even still already always never often sometimes now today tomorrow yesterday tonight here there soon later please") {
		m[w] = true
	}
	return m
}()

var dictGiven = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields("amber hazel ruby willow grace hope faith autumn summer april june ivy pearl crystal constance prudence florence patience charity serenity melody harmony destiny trinity genesis serena valencia will max bill harry august virginia dakota forest scarlet river") {
		m[w] = true
	}
	return m
}()

func isGiven(w string) bool   { return givenNames[w] || shortGiven[w] || dictGiven[w] }
func isSurname(w string) bool { return surnames[w] || shortSurnames[w] }

func strongGivenEvidence(w string) bool {
	return isGiven(w) || !inDictionary(w) || hasNameSignal(w) || strings.ContainsAny(w, "qxzj")
}

// placeholderWords are metasyntactic identifiers (foo, bar, baz,
// qux, ...). A pair drawn entirely from this set is placeholder
// code (foo(bar,baz)), never a person; a single placeholder token
// next to a real name token (marcus-bar) still pairs normally.
var placeholderWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields("foo bar baz qux quux corge grault garply plugh xyzzy thud") {
		m[w] = true
	}
	return m
}()

// namePairOK tiered validator (architect round-3): dictionary inversion.
// Both-dictionary with no lexicon anchor never masks (tech/prose bigrams);
// lexicon/asymmetric/both-non-dictionary tiers mask.
func namePairOK(a, b string) bool {
	if a == "" || b == "" || len(a) > 24 || len(b) > 24 {
		return false
	}
	if placeholderWords[a] && placeholderWords[b] {
		return false
	}
	// Tier 1 lexicon pair first: will smith / august wilson / max weber
	// must beat function-word/month/tech brakes on the given name.
	if isGiven(a) && isSurname(b) {
		return true
	}
	if isPlacePair(a, b) || a == b {
		return false
	}
	// Tier 3 asymmetric given before brakes (virginia woolf, dakota fanning).
	if isGiven(a) && (!inDictionary(b) || hasNameSignal(b)) && !techStop[b] &&
		!functionWords[b] {
		return true
	}
	if (dictGiven[a] || shortGiven[a]) && strings.HasSuffix(b, "ing") &&
		len(b) >= 6 && !commonProseWords[b] && !inDictionary(strings.TrimSuffix(b, "ing")) {
		return true
	}
	// Hyphenated identifier tokens whose parts are all ordinary words
	// are not names: tool-choice function-call, max-tokens config.
	// (Lexicon hyphenated names already returned true above.)
	for _, w := range []string{a, b} {
		if strings.Contains(w, "-") {
			allOrdinary := true
			for _, part := range strings.Split(w, "-") {
				if part == "" || !(inDictionary(part) || techStop[part] ||
					commonProseWords[part] || functionWords[part] ||
					nonNameWords[part]) {
					allOrdinary = false
				}
			}
			if allOrdinary {
				return false
			}
		}
	}
	// Tier 0 hard brakes.
	if functionWords[a] || functionWords[b] || techStop[a] || techStop[b] ||
		numberWords[a] || numberWords[b] {
		return false
	}
	if (stateNames[b] && !isGiven(a)) || (stateNames[a] && !isGiven(b)) {
		return false
	}
	if nonNameWords[a] || nonNameWords[b] {
		return false
	}
	// Tier 2 asymmetric surname (common-word surnames included).
	if isSurname(b) && strongGivenEvidence(a) && !inDictionary(a) || isSurname(b) && isGiven(a) {
		return true
	}
	// Tier 2b dictionary given-ish + rare surname-suffix surname.
	if !inDictionary(b) && (strings.HasSuffix(b, "aker") || strings.HasSuffix(b, "sson") ||
		strings.HasSuffix(b, "wicz") || strings.HasSuffix(b, "opoulos")) &&
		!functionWords[a] && !techStop[a] {
		return true
	}
	// Tier 4 both non-dictionary, vowel-bearing, no prose suffix.
	if len(a) >= 3 && len(b) >= 3 && !inDictionary(a) && !inDictionary(b) {
		for _, w := range []string{a, b} {
			if !strings.ContainsAny(w, "aeiouy") {
				return false
			}
			for _, suf := range proseSuffixes {
				if suf == "ance" || suf == "ence" || suf == "age" {
					continue
				}
				if strings.HasSuffix(w, suf) {
					return false
				}
			}
		}
		return true
	}
	// Short rare pair (zeb quuxworth) via existing validator.
	return validShortLowercaseName(a + " " + b)
}

var dottedQuadSeq = regexp.MustCompile(`\d+(?:\.\d+){3,}`)

func scanRemaining(text string, shadow bool) []Finding {
	var out []Finding
	add := func(id, cat string, start, end int) {
		f := Finding{RuleID: id, Category: cat, Start: start, End: end, Value: text[start:end], FromShadow: shadow}
		if shadow {
			f.shadowStart, f.shadowEnd = f.Start, f.End
			f.Start, f.End = -1, -1
		}
		out = append(out, f)
	}
	// Overlapping lowercase/mixed-case name pairs + initial triples.
	toks := tokenizeWords(text)
	for i := 0; i+1 < len(toks); i++ {
		a, b := toks[i], toks[i+1]
		if !adjacent(text, a, b) {
			if strings.Contains(text[a.end:b.start], ",") && namePairOK(b.lower, a.lower) {
				add("name_lowercase_pair_scan", "person", a.start, b.end)
			}
			// Initial with dot: a. quuxworth / zebedee q. quuxworth
			if len(a.lower) == 1 && strings.HasPrefix(text[a.end:b.start], ".") &&
				len(b.lower) >= 4 && (hasNameSignal(b.lower) || strings.HasSuffix(b.lower, "wick") || isSurname(b.lower)) {
				add("name_initial_rare_scan", "person", a.start, b.end)
			}
			continue
		}
		// Particle triple: ludwig van beethoven
		if i+2 < len(toks) && nameParticles[b.lower] && adjacent(text, b, toks[i+2]) &&
			(namePairOK(a.lower, toks[i+2].lower) || isSurname(toks[i+2].lower) ||
				!inDictionary(toks[i+2].lower)) {
			add("name_lowercase_pair_scan", "person", a.start, toks[i+2].end)
		}
		// File-extension token glued to a filename does not start a
		// name pair with the next word: archive.tar.gz now,
		// report.pdf today.
		if a.start > 0 && text[a.start-1] == '.' && fileExts[a.lower] {
			continue
		}
		if namePairOK(a.lower, b.lower) {
			add("name_lowercase_pair_scan", "person", a.start, b.end)
			continue
		}
		// Initial + rare surname: "a quuxworth", "al b quuxworth" (pair
		// b+quuxworth handled here when b is a single letter).
		if len(a.lower) == 1 && len(b.lower) >= 4 && !strings.Contains(b.lower, "-") && !commonProseWords[b.lower] &&
			(surnames[b.lower] || shortSurnames[b.lower] || hasNameSignal(b.lower) || strings.HasSuffix(b.lower, "wick")) {
			add("name_initial_rare_scan", "person", a.start, b.end)
		}
	}
	// IPv4 windows inside dotted sequences (embedded/5-octet forms),
	// offset-aware version exemption (keyword immediately before quad).
	for _, loc := range dottedQuadSeq.FindAllStringIndex(text, -1) {
		seq := text[loc[0]:loc[1]]
		parts := strings.Split(seq, ".")
		offsets := make([]int, len(parts))
		pos := loc[0]
		for i, p := range parts {
			offsets[i] = pos
			pos += len(p) + 1
		}
		for i := 0; i+3 < len(parts); i++ {
			ok := true
			for _, p := range parts[i : i+4] {
				// Leading zeros allowed (010.0.0.1 is an IP in decimal or
				// octal reading either way); length-capped so dotted
				// date/version strings with long groups stay clean.
				n, err := strconv.Atoi(p)
				if err != nil || n > 255 || len(p) > 6 || len(strings.TrimLeft(p, "0")) > 3 {
					ok = false
					break
				}
			}
			if !ok {
				continue
			}
			start := offsets[i]
			end := offsets[i+3] + len(parts[i+3])
			quad := text[start:end]
			if quad == "0.0.0.0" || quad == "255.255.255.255" {
				continue
			}
			versioned := false
			{
				j := start
				for j > 0 && (text[j-1] == ' ' || text[j-1] == '\t') {
					j--
				}
				if j > 0 && (text[j-1] == ':' || text[j-1] == '=' || text[j-1] == '-') {
					j--
					for j > 0 && (text[j-1] == ' ' || text[j-1] == '\t') {
						j--
					}
				}
				k := j
				for k > 0 && unicode.IsLetter(rune(text[k-1])) {
					k--
				}
				tok := strings.ToLower(text[k:j])
				if tok == "v" && j == start {
					versioned = true
				}
				if j < start { // separator between keyword and quad required
					for _, w := range []string{"version", "ver", "release", "build", "semver"} {
						if tok == w {
							versioned = true
						}
					}
				}
			}
			if versioned {
				continue
			}
			add("ipv4_bare_scan", CatIdentity, start, end)
		}
	}
	out = append(out, scanMacNosep(text, shadow)...)
	out = append(out, scanReidentification(text, toks, shadow)...)
	return out
}

// --- reidentification validation -----------------------------------------

var roleNouns = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`
oboist cellist violinist pianist guitarist drummer singer musician artist
midwife nurse doctor surgeon dentist pharmacist therapist counselor teacher
student patient client employee member director principal owner tenant
borrower applicant child parent guardian resident worker driver engineer
manager officer founder partner associate coach player writer developer
designer analyst accountant lawyer judge clerk cashier janitor cook server
barista librarian veterinarian electrician plumber carpenter mechanic pilot
captain professor researcher scientist technician administrator coordinator
specialist representative agent broker vendor customer subscriber inspector
auditor translator interpreter photographer journalist editor publisher
athlete referee aide caregiver chef priest mayor newborn orphan diabetic nanny tutor librarian custodian groundskeeper
electrician welder machinist farmer rancher fisherman firefighter paramedic
`) {
		m[w] = true
		m[w+"s"] = true
	}
	return m
}()

func hasRoleNoun(s string) bool {
	for _, w := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return r == ' ' || r == '\t' || r == ',' || r == '.'
	}) {
		if roleNouns[w] {
			return true
		}
	}
	return false
}

var quasiCtxRe = regexp.MustCompile(`(?i)\bage\s+\d|\bzip\b|\bborn\b|\bdob\b`)

func validShortLowercaseName(val string) bool {
	parts := strings.Fields(val)
	if len(parts) != 2 {
		return false
	}
	words := []string{normalizeNameWord(parts[0]), normalizeNameWord(parts[1])}
	if len(words[0]) >= 4 && len(words[1]) >= 4 {
		return false
	}
	strong := false
	for _, w := range words {
		if len(w) < 2 || len(w) > 24 {
			return false
		}
		if nonNameWords[w] || commonProseWords[w] || numberWords[w] || techStop[w] {
			return false
		}
		lexicon := givenNames[w] || surnames[w] || shortGiven[w] || shortSurnames[w]
		if !lexicon {
			for _, suf := range proseSuffixes {
				if strings.HasSuffix(w, suf) {
					return false
				}
			}
		}
		if lexicon || strings.ContainsAny(w, "qxzj") {
			strong = true
		}
		for _, suf := range surnameSuffixes {
			if len(w) > len(suf)+1 && strings.HasSuffix(w, suf) {
				strong = true
			}
		}
	}
	return strong
}

var numberWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields("one two three four five six seven eight nine ten eleven twelve dozen few many several") {
		m[w] = true
	}
	return m
}()

// --- reidentification token scanner --------------------------------------
// Marker (closed class) -> trait/head (open class, generative predicate)
// -> anchor (capitalized org / scope / quasi-identifier, same clause).
// Tech brake is a property of the head noun, never surrounding context.

var kinshipHeads = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields("man woman girl boy mother father parent child baby twin spouse husband wife son daughter brother sister grandmother grandfather grandparent teenager adult elder widow widower lady gentleman person people") {
		m[w] = true
	}
	return m
}()

var nonPersonHeads = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields("server computer printer router ladder widget feature building room door entrance copy version way thing option reason time difference problem issue question identifier id key constraint index value name source point pattern system service process thread worker queue pool rack database package storage cluster repository codebase table column field record file folder page site app tool library framework module component container deployment microservice webhook dashboard gadget element document barrier trailer playground exit chapter section page paragraph verse stanza volume edition issue article story book film song track episode season level stage phase step part piece item number letter word line column row cell node edge vertex layer tier rank grade class category type kind sort form shape size color colour model brand release build commit branch tag label title heading caption footnote appendix index glossary summary overview introduction conclusion") {
		m[w] = true
	}
	return m
}()

var ambiguousHeads = map[string]bool{"client": true, "user": true, "member": true, "account": true}

func pluralFold(w string) string {
	switch w {
	case "men":
		return "man"
	case "women":
		return "woman"
	case "children":
		return "child"
	case "people":
		return "person"
	}
	if strings.HasSuffix(w, "ies") && len(w) > 4 {
		return strings.TrimSuffix(w, "ies") + "y"
	}
	if strings.HasSuffix(w, "ves") && len(w) > 4 {
		return strings.TrimSuffix(w, "ves") + "fe"
	}
	if strings.HasSuffix(w, "sses") || strings.HasSuffix(w, "xes") ||
		strings.HasSuffix(w, "ches") || strings.HasSuffix(w, "shes") {
		return strings.TrimSuffix(w, "es")
	}
	if strings.HasSuffix(w, "s") && len(w) > 3 {
		return strings.TrimSuffix(w, "s")
	}
	return w
}

func isPersonHead(w string) bool {
	w = pluralFold(w)
	if nonPersonHeads[w] {
		return false
	}
	if roleNouns[w] || kinshipHeads[w] {
		return true
	}
	for _, suf := range []string{"ist", "ian", "keeper", "maker", "smith", "wright", "eer", "eur", "ier"} {
		if strings.HasSuffix(w, suf) && len(w) > len(suf)+2 {
			return true
		}
	}
	// Agentive -er/-or only when the stem is a dictionary verb
	// (leader->lead, teacher->teach, manager->manage): chapter->chapt,
	// server->serv, ladder->ladd are not agentive person heads.
	for _, suf := range []string{"er", "or"} {
		if strings.HasSuffix(w, suf) && len(w) >= 6 {
			stem := strings.TrimSuffix(w, suf)
			if inDictionary(stem) || inDictionary(stem+"e") {
				return true
			}
		}
	}
	for _, suf := range []string{"ant", "ent", "ee"} {
		if strings.HasSuffix(w, suf) && len(w) >= 7 && !inDictionary(w) {
			return true
		}
	}
	return false
}

var anchorPreps = map[string]bool{
	"at": true, "in": true, "on": true, "of": true, "within": true,
	"from": true, "for": true, "with": true, "among": true, "by": true, "to": true,
}

var superlatives = map[string]bool{
	"youngest": true, "oldest": true, "first": true, "last": true,
	"earliest": true, "latest": true, "tallest": true, "shortest": true,
	"newest": true, "eldest": true, "senior": true,
}

// digitCountBetween reports whether text[a:b] contains a digit run
// (a count the word tokenizer cannot see, e.g. the 12 in "of 12 nurses").
func digitCountBetween(text string, a, b int) bool {
	if a < 0 || b > len(text) || a >= b {
		return false
	}
	for i := a; i < b; i++ {
		if text[i] >= '0' && text[i] <= '9' {
			return true
		}
	}
	return false
}

// precededByOne reports whether the word/digit immediately before offset
// is "one" or "1" (the "1 of 12 nurses" marker head).
func precededByOne(text string, off int) bool {
	return oneStartBefore(text, off) < off
}

func oneStartBefore(text string, off int) int {
	j := off
	for j > 0 && (text[j-1] == ' ' || text[j-1] == '\t') {
		j--
	}
	if j >= 3 && strings.EqualFold(text[j-3:j], "one") &&
		(j == 3 || !unicode.IsLetter(rune(text[j-4]))) {
		return j - 3
	}
	if j >= 1 && text[j-1] == '1' && (j == 1 || (text[j-2] < '0' || text[j-2] > '9')) {
		return j - 1
	}
	return off
}

var fractionReidRe = regexp.MustCompile(`\b1\s*/\s*\d+\s+`)

func scanReidentification(text string, toks []wordTok, shadow bool) []Finding {
	var out []Finding
	add := func(start, end int) {
		f := Finding{RuleID: "reidentification_scan", Category: CatIdentity,
			Start: start, End: end, Value: text[start:end], FromShadow: shadow}
		if shadow {
			f.shadowStart, f.shadowEnd = f.Start, f.End
			f.Start, f.End = -1, -1
		}
		out = append(out, f)
	}
	// Fraction form: 1/12 nurses (digits invisible to word tokenizer).
	for _, loc := range fractionReidRe.FindAllStringIndex(text, -1) {
		head := -1
		seen := 0
		for j := 0; j < len(toks) && seen < 3; j++ {
			if toks[j].start < loc[1] {
				continue
			}
			if anchorPreps[toks[j].lower] && head >= 0 {
				break
			}
			if functionWords[toks[j].lower] {
				continue
			}
			head = j
			seen++
			if isPersonHead(toks[j].lower) {
				break
			}
		}
		if head < 0 || !isPersonHead(toks[head].lower) {
			continue
		}
		if !roleNouns[pluralFold(toks[head].lower)] &&
			!kinshipHeads[pluralFold(toks[head].lower)] {
			braked := false
			for j := 0; j < head; j++ {
				if toks[j].start >= loc[1] && nonPersonHeads[pluralFold(toks[j].lower)] {
					braked = true
				}
			}
			if braked {
				continue
			}
		}
		add(loc[0], toks[head].end)
	}
	clauseBreak := func(a, b wordTok) bool {
		sep := text[a.end:b.start]
		return strings.ContainsAny(sep, ",.;\n")
	}
	for i := 0; i < len(toks); i++ {
		// Marker parse.
		markerEnd := -1 // index after marker
		markerStart := i
		w := toks[i].lower
		switch {
		case w == "only" || w == "sole" || w == "single" || w == "lone" ||
			w == "unique" || superlatives[w]:
			markerEnd = i + 1
		case (w == "exactly" || w == "just" || w == "merely") &&
			i+1 < len(toks) && toks[i+1].lower == "one":
			markerEnd = i + 2
		case (w == "exactly" || w == "just" || w == "merely") &&
			i+1 < len(toks) && digitCountBetween(text, toks[i].end, toks[i+1].start):
			// exactly 1 nurse (digit invisible to the word tokenizer)
			markerEnd = i + 1
		case w == "of" && i+1 < len(toks) && digitCountBetween(text, toks[i].end, toks[i+1].start) &&
			precededByOne(text, toks[i].start):
			// 1 of 12 nurses / one of 12 nurses with digit count: the
			// count token is invisible to the word tokenizer, so parse
			// the raw gap. Marker starts at "of"; span start is adjusted
			// below via markerStart.
			markerEnd = i + 1
			markerStart = i
		case w == "one" && i+1 < len(toks) &&
			(toks[i+1].lower == "of" || toks[i+1].lower == "among" || toks[i+1].lower == "in"):
			j := i + 2
			if j < len(toks) && toks[j].lower == "the" {
				j++
			}
			if j < len(toks) && toks[j].lower == "only" {
				j++
			}
			if j < len(toks) && j > i+1 && digitCountBetween(text, toks[j-1].end, toks[j].start) {
				// one of the 12 nurses / one among 12 nurses: digit
				// count is invisible to the word tokenizer.
				markerEnd = j
			}
			if j < len(toks) && (numberWords[toks[j].lower] || toks[j].lower == "few" ||
				toks[j].lower == "a") {
				if toks[j].lower == "a" {
					j++ // a few / a handful of
					if j < len(toks) && toks[j].lower == "handful" {
						j++
						if j < len(toks) && toks[j].lower == "of" {
							j++
						}
					} else if j < len(toks) && toks[j].lower == "few" {
						j++
					}
				} else {
					j++
				}
				markerEnd = j
			}
		}
		if markerEnd < 0 || markerEnd >= len(toks) {
			continue
		}
		// Head: last content token before anchor prep / clause break,
		// within 8 tokens of marker.
		head := -1
		anchor := -1
		for j := markerEnd; j < len(toks) && j < markerEnd+8; j++ {
			if j > markerEnd && clauseBreak(toks[j-1], toks[j]) {
				break
			}
			if anchorPreps[toks[j].lower] && j > markerEnd {
				anchor = j
				break
			}
			if functionWords[toks[j].lower] && toks[j].lower != "only" {
				continue
			}
			head = j
		}
		if head < 0 {
			continue
		}
		headWord := pluralFold(toks[head].lower)
		if nonPersonHeads[headWord] {
			continue
		}
		// Org anchor: capitalized token(s) after anchor prep, or
		// possessive capitalized token before marker.
		orgEnd := -1
		if anchor >= 0 {
			for j := anchor + 1; j < len(toks) && j <= anchor+4; j++ {
				if toks[j].lower == "the" || toks[j].lower == "a" || toks[j].lower == "an" {
					continue
				}
				raw := text[toks[j].start:toks[j].end]
				if len(raw) > 0 && raw[0] >= 'A' && raw[0] <= 'Z' {
					orgEnd = toks[j].end
				} else {
					break
				}
			}
		}
		possessiveOrg := false
		if i > 0 {
			raw := text[toks[i-1].start:toks[i-1].end]
			if len(raw) > 0 && raw[0] >= 'A' && raw[0] <= 'Z' &&
				strings.Contains(text[toks[i-1].end:toks[i].start], "'") {
				possessiveOrg = true
			}
		}
		person := isPersonHead(toks[head].lower)
		ambiguous := ambiguousHeads[headWord]
		// Non-person modifier brakes generic heads: "exactly 1 server
		// leader" / "only database leader" do not mask, while explicit
		// role heads ("database administrator") still do.
		if !roleNouns[headWord] && !kinshipHeads[headWord] {
			braked := false
			for j := markerEnd; j < head; j++ {
				if nonPersonHeads[pluralFold(toks[j].lower)] {
					braked = true
				}
			}
			if braked {
				continue
			}
		}
		// Same-clause quasi-identifier after head.
		quasi := false
		{
			end := toks[head].end
			limit := min(len(text), end+80)
			clause := text[end:limit]
			if idx := strings.IndexAny(clause, ".;\n"); idx >= 0 {
				clause = clause[:idx]
			}
			quasi = quasiCtxRe.MatchString(clause)
		}
		mask := false
		switch {
		case orgEnd >= 0 || possessiveOrg:
			// Uniqueness + named org: fail-closed unless non-person head
			// (already excluded) or ambiguous head with tech scope.
			mask = true
			if ambiguous && anchor >= 0 && anchor+1 < len(toks) &&
				nonPersonHeads[pluralFold(toks[anchor+1].lower)] {
				mask = false
			}
		case person && !ambiguous:
			mask = true
		case ambiguous && quasi:
			mask = true
		case person && quasi:
			mask = true
		}
		if !mask {
			continue
		}
		end := toks[head].end
		if orgEnd > end {
			end = orgEnd
		}
		start := toks[markerStart].start
		if markerStart == i && w == "of" {
			// Include the leading "1"/"one" before "of" in the span.
			start = oneStartBefore(text, toks[i].start)
		}
		add(start, end)
	}
	// Trait + person head + org (any case): left-handed oboist at harwell.
	for i := 0; i+2 < len(toks); i++ {
		if !strings.Contains(toks[i].lower, "-") {
			continue
		}
		// head within next 2 tokens, then anchor prep + org token.
		for h := i + 1; h <= i+2 && h+2 < len(toks); h++ {
			if !isPersonHead(toks[h].lower) {
				continue
			}
			if anchorPreps[toks[h+1].lower] {
				rawOrg := text[toks[h+2].start:toks[h+2].end]
				if (len(rawOrg) > 0 && rawOrg[0] >= 'A' && rawOrg[0] <= 'Z') ||
					!inDictionary(toks[h+2].lower) {
					add(toks[i].start, toks[h+2].end)
				}
			}
		}
	}
	return out
}

// --- MAC no-separator scan (adjacent-label brake) ------------------------
// A bare 12-hex token masks fail-closed as a possible MAC, EXCEPT when
// an object-hash label is immediately adjacent to it: commit / git /
// sha / hash / revision / blob / tree / object / checksum / digest /
// fingerprint / cherry-pick, and the container/image/build/etag/md5/
// snapshot labels (container abc123def456, image digest abc...,
// etag: "abc...", md5 abc..., snapshot id abc...). A label elsewhere
// in the sentence ("the commit history mentions abc123def456", a
// second hash after "commit <sha> and <sha>") does NOT brake. An
// explicit MAC label in the surrounding window wins over the brake
// and also masks all-digit / repeated-pattern tokens.
var macNosepRe = regexp.MustCompile(`\b[0-9a-fA-F]{12}\b`)

var macBrakeLabels = map[string]bool{
	"commit": true, "git": true, "sha": true, "sha1": true,
	"sha256": true, "sha512": true, "hash": true, "revision": true,
	"rev": true, "blob": true, "tree": true, "object": true,
	"checksum": true, "digest": true, "fingerprint": true,
	"cherry": true, "container": true, "image": true, "build": true,
	"etag": true, "md5": true, "md5sum": true, "snapshot": true,
	"docker": true, "oci": true, "layer": true, "manifest": true,
	"artifact": true,
}

var macBrakeSuffixLabels = map[string]bool{
	"id": true, "digest": true, "hash": true, "sha": true,
	"sha1": true, "sha256": true, "checksum": true, "number": true,
	"no": true, "ref": true, "reference": true, "value": true,
	"tag": true, "sum": true, "show": true, "log": true, "diff": true,
}

// macBrakeAdjacent reports whether the token immediately before offset
// start (allowing separators : = # " ' ( [ and whitespace, and an
// optional suffix word like "container id" / "image digest") is an
// object-hash label.
func macBrakeAdjacent(text string, start int) bool {
	// Collect up to two preceding alphanumeric tokens.
	var toks []string
	j := start
	for len(toks) < 2 && j > 0 {
		for j > 0 && !isAlnumByte(text[j-1]) {
			j--
		}
		k := j
		for k > 0 && isAlnumByte(text[k-1]) {
			k--
		}
		if k == j {
			break
		}
		toks = append(toks, strings.ToLower(text[k:j]))
		j = k
		// A sentence/clause boundary between label and value breaks
		// adjacency: "commit. abc..." is not a labelled hash. The
		// separator run just skipped sits between toks[0] and the
		// value; check it on the first iteration only.
		if len(toks) == 1 {
			sep := text[j:start]
			// j is now at the start of toks[0]; the run between the
			// end of toks[0] and the value is what matters.
			end := j + len(toks[0])
			sep = text[end:start]
			if strings.ContainsAny(sep, ".;\n") || len(sep) > 4 {
				return false
			}
		}
	}
	if len(toks) == 0 {
		return false
	}
	if macBrakeLabels[toks[0]] {
		return true
	}
	return len(toks) == 2 && macBrakeSuffixLabels[toks[0]] &&
		macBrakeLabels[toks[1]]
}

func isAlnumByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func scanMacNosep(text string, shadow bool) []Finding {
	var out []Finding
	for _, loc := range macNosepRe.FindAllStringIndex(text, -1) {
		m := text[loc[0]:loc[1]]
		l := strings.ToLower(m)
		if l == "ffffffffffff" || l == "000000000000" {
			continue
		}
		winStart := loc[0] - 80
		if winStart < 0 {
			winStart = 0
		}
		winEnd := loc[1] + 80
		if winEnd > len(text) {
			winEnd = len(text)
		}
		macLabel := macCtxRe.MatchString(text[winStart:winEnd])
		if !macLabel && macBrakeAdjacent(text, loc[0]) {
			continue
		}
		if !strings.ContainsAny(l, "abcdef") && !macLabel {
			continue
		}
		if l[0:2] == l[2:4] && l[2:4] == l[4:6] && l[4:6] == l[6:8] &&
			l[6:8] == l[8:10] && l[8:10] == l[10:12] && !macLabel {
			continue
		}
		f := Finding{RuleID: "mac_nosep", Category: CatIdentity,
			Start: loc[0], End: loc[1], Value: m, FromShadow: shadow}
		if shadow {
			f.shadowStart, f.shadowEnd = f.Start, f.End
			f.Start, f.End = -1, -1
		}
		out = append(out, f)
	}
	return out
}
