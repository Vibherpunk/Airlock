package schema

import (
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/Vibherpunk/airlock/internal/detector"
)

// Data-URI and inline/source payload handling (P1).
//
// Textual payloads (text/*, image/svg+xml, +json, +xml, csv, and the
// other text-shaped subtypes) are decoded in full, scanned, and
// redacted in the decoded form, then re-encoded in the original
// encoding (base64 stays base64, percent-encoded stays percent-
// encoded, plain stays plain). A clean payload forwards byte-for-byte
// untouched. Secrets and read-only/no-session redact-category
// findings block, exactly as in ordinary text.
//
// Binary payloads (image/audio/video/font/model, PDF, archives,
// octet-stream, unknown application/*) cannot be span-redacted
// without corrupting them, so their printable strings (ASCII/UTF-8
// runs and UTF-16 runs) plus encoded forms inside them (base64 /
// hex / percent blobs, caught by the detector shadow scan) are
// scanned and a sensitive finding blocks, or diverts to the local
// backend when the workflow diverts multimodal / the category.
// The same handling applies to inlineData.data and source.data,
// keyed by the sibling mimeType/media_type.

type payloadCtx struct {
	mime     string // lowercased base mime, may be ""
	encoding string // "base64", "plain", or "" (unknown: sniff)
	// explicitBase64: the payload declared itself base64 (data-URI
	// ;base64 marker, source type "base64", b64_json), so a
	// non-base64 payload fails closed. Implied base64 (inlineData
	// data, whose spec form is base64 but which clients also fill
	// with plain text) instead raw-scans a non-base64 payload as
	// plain text so "Jane Public" in inlineData text/plain is
	// redacted, never forwarded on a lenient gibberish decode.
	explicitBase64 bool
}

func isTextualMime(mime string) bool {
	mime = strings.ToLower(strings.TrimSpace(mime))
	if mime == "" {
		return true // data: default is text/plain
	}
	typ, subtype, ok := strings.Cut(mime, "/")
	if !ok {
		return bareContentKinds[typ] && typ != "image" && typ != "audio" &&
			typ != "video" && typ != "document" && typ != "file" &&
			typ != "pdf" && typ != "base64"
	}
	if typ == "text" {
		return true
	}
	if mime == "image/svg+xml" || mime == "image/svg" {
		return true
	}
	if strings.HasSuffix(subtype, "+json") || strings.HasSuffix(subtype, "+xml") ||
		strings.HasSuffix(subtype, "+text") || strings.HasSuffix(subtype, "+csv") {
		return true
	}
	switch subtype {
	case "json", "xml", "javascript", "ecmascript", "typescript",
		"x-typescript", "x-ndjson", "ndjson", "yaml", "x-yaml",
		"csv", "html", "xhtml+xml", "atom+xml", "rss+xml",
		"problem+json", "problem+xml", "ld+json", "geo+json",
		"hal+json", "vnd.api+json", "fhir+json", "fhir+xml",
		"sparql-query", "graphql", "x-sh", "x-shellscript",
		"x-python", "x-java-source", "x-c", "x-c++", "x-go",
		"x-rust", "x-ruby", "x-php", "css", "markdown", "x-markdown",
		"rtf", "x-tex", "x-latex", "x-bibtex", "calendar", "vcard",
		"x-vcard", "directory", "x-www-form-urlencoded",
		"tab-separated-values", "x-tsv", "svg+xml":
		return true
	}
	return false
}

func isBinaryMime(mime string) bool { return !isTextualMime(mime) }

// decodeBase64Payload decodes standard or URL-safe base64, tolerating
// whitespace and missing padding. Invalid alphabet is an error.
func decodeBase64Payload(s string) ([]byte, error) {
	clean := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s)
	if clean == "" {
		return nil, nil
	}
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '+' || c == '/' ||
			c == '-' || c == '_' || c == '=') {
			return nil, errInvalidBase64
		}
	}
	padded := clean
	if rem := len(padded) % 4; rem != 0 {
		padded += strings.Repeat("=", 4-rem)
	}
	if b, err := base64.StdEncoding.DecodeString(padded); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(padded)
}

type payloadError string

func (e payloadError) Error() string { return string(e) }

const errInvalidBase64 = payloadError("invalid base64 payload")

func looksLikeBase64Text(s string) bool {
	t := strings.TrimSpace(s)
	if len(t) < 8 || len(t)%4 != 0 {
		return false
	}
	b, err := decodeBase64Payload(t)
	if err != nil || len(b) == 0 {
		return false
	}
	if !utf8.Valid(b) {
		return false
	}
	printable := 0
	for _, r := range string(b) {
		if r >= 32 && r != 127 || r == '\n' || r == '\r' || r == '\t' {
			printable++
		}
	}
	total := utf8.RuneCount(b)
	return total > 0 && float64(printable)/float64(total) >= 0.9
}

func percentEncodePayload(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			const hexd = "0123456789ABCDEF"
			b.WriteByte('%')
			b.WriteByte(hexd[c>>4])
			b.WriteByte(hexd[c&0xf])
		}
	}
	return b.String()
}

func divertTotal(res *WalkResult) int {
	n := 0
	for _, v := range res.DivertCategories {
		n += v
	}
	return n
}

// validBase64Payload is strict decode validation: base64 alphabet
// (standard or URL-safe, not mixed), sane padding, length not
// 1 mod 4, and canonical trailing bits (re-encoding the decoded
// bytes reproduces the payload). Plain text that merely consists
// of base64-alphabet characters ("JanePublic", "412-34-5678")
// fails canonical validation instead of leniently decoding to
// gibberish and forwarding raw. Missing padding is tolerated.
func validBase64Payload(s string) bool {
	clean := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s)
	if clean == "" {
		return true
	}
	// Whitespace inside a declared-base64 payload is tolerated by
	// encoders (line wrapping); a space between words is not
	// distinguishable from wrapping here, so the alphabet check
	// below runs on the whitespace-stripped form and the caller
	// additionally raw-scans. A payload with a space that is plain
	// prose ("Jane Public") still fails: its stripped form is
	// non-canonical (length/trailing bits) in the general case,
	// and the raw-direct scan catches the rest.
	if len(clean)%4 == 1 {
		return false
	}
	pad := 0
	for pad < len(clean) && clean[len(clean)-1-pad] == '=' {
		pad++
	}
	if pad > 2 || (pad > 0 && len(clean)%4 != 0) {
		return false
	}
	body := clean[:len(clean)-pad]
	urlSafe := strings.ContainsAny(body, "-_")
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' {
			continue
		}
		if urlSafe && (c == '-' || c == '_') {
			continue
		}
		if !urlSafe && (c == '+' || c == '/') {
			continue
		}
		return false
	}
	b, err := decodeBase64Payload(clean)
	if err != nil {
		return false
	}
	enc := base64.StdEncoding
	if urlSafe {
		enc = base64.URLEncoding
	}
	return strings.TrimRight(enc.EncodeToString(b), "=") ==
		strings.TrimRight(clean, "=")
}

// rawDirectSensitive reports whether the raw payload string itself
// carries a direct (non-shadow) sensitive finding: plain text
// sitting in a base64 field, or a name slug literally present as a
// substring of a base64 blob. Shadow findings are excluded; the
// decoded form is scanned separately.
func rawDirectSensitive(payload string, eng *detector.Engine, opts Options) bool {
	valid := validBase64Payload(payload)
	for _, f := range eng.Scan(payload) {
		if f.FromShadow {
			continue
		}
		// Line-wrapped base64 fragments pair as an initial+rare
		// name or lowercase pair across the wrap; that is a
		// wrapping artifact, not plain text in the field. A real
		// plain name makes the payload non-canonical base64, so
		// valid==false there and the finding still counts.
		if valid && (f.RuleID == "name_initial_rare_scan" ||
			f.RuleID == "name_lowercase_pair_scan") {
			continue
		}
		if classifyFinding(f, opts) != actionIgnore {
			return true
		}
	}
	return false
}

// processTextualPayload decodes, scans/redacts, and re-encodes a
// textual payload. encoding is "base64", "percent", "plain", or ""
// (sniff base64 vs plain). Returns the possibly re-encoded payload.
func processTextualPayload(payload, encoding, parentKey string, readOnly, explicitBase64 bool, eng *detector.Engine, opts Options, res *WalkResult) string {
	enc := encoding
	decoded := payload
	switch enc {
	case "base64":
		if !validBase64Payload(payload) || strings.Contains(payload, " ") &&
			rawDirectSensitive(payload, eng, opts) {
			// Not valid base64: plain text in a base64 field.
			// Explicitly-declared base64 fails closed; implied
			// base64 (inlineData) raw-scans/redacts as plain.
			if explicitBase64 {
				if allowlistEnforced(opts) {
					res.BlockFindings = append(res.BlockFindings, detector.Finding{
						RuleID: "data_uri_undecodable", Category: detector.CatIdentity, Value: payload})
					noteBlockContext(res, parentKey)
				}
				return payload
			}
			return processPlainString(payload, parentKey, readOnly, eng, opts, res)
		}
		b, err := decodeBase64Payload(payload)
		if err != nil {
			if allowlistEnforced(opts) {
				res.BlockFindings = append(res.BlockFindings, detector.Finding{
					RuleID: "data_uri_undecodable", Category: detector.CatIdentity, Value: payload})
				noteBlockContext(res, parentKey)
			}
			return payload
		}
		decoded = string(b)
	case "percent":
		decoded = detector.LossyPercentDecode(payload)
	case "":
		if looksLikeBase64Text(payload) {
			b, err := decodeBase64Payload(payload)
			if err == nil {
				enc = "base64"
				decoded = string(b)
			} else {
				enc = "plain"
			}
		} else {
			enc = "plain"
		}
	}
	beforeBlocks := len(res.BlockFindings)
	beforeDivert := divertTotal(res)
	redacted := processPlainString(decoded, "", readOnly, eng, opts, res)
	if len(res.BlockFindings) > beforeBlocks || divertTotal(res) > beforeDivert {
		return payload // blocked, or caller diverts the original
	}
	if redacted == decoded {
		// Decoded form clean, but the raw payload itself may carry
		// a direct sensitive span (plain text that happened to be
		// canonical base64, or a slug substring of the blob):
		// raw-scan it instead of forwarding byte-for-byte.
		if enc == "base64" && rawDirectSensitive(payload, eng, opts) {
			return processPlainString(payload, parentKey, readOnly, eng, opts, res)
		}
		return payload // clean: byte-for-byte untouched
	}
	res.Mutated = true
	switch enc {
	case "base64":
		return base64.StdEncoding.EncodeToString([]byte(redacted))
	case "percent":
		// Re-encode only when the original was percent-encoded or
		// the redacted form needs it (#, %, controls, non-ASCII);
		// otherwise keep the readable payload form.
		needs := strings.Contains(payload, "%")
		if !needs {
			for i := 0; i < len(redacted); i++ {
				if redacted[i] == '#' || redacted[i] == '%' ||
					redacted[i] < 32 && redacted[i] != '\n' && redacted[i] != '\t' ||
					redacted[i] >= 127 {
					needs = true
					break
				}
			}
		}
		if needs {
			return percentEncodePayload(redacted)
		}
		return redacted
	default:
		return redacted
	}
}

// printableStrings extracts ASCII/UTF-8 printable runs (>= 4 bytes)
// and UTF-16LE/BE printable runs from binary data, joined with blank
// lines so words never pair across a binary boundary. The extracted
// text is capped at head+tail 64 KiB each (the same bound as the
// base64 shadow scan); the middle of a very large binary's printable
// content is a documented residual.
const maxPrintableScanBytes = 128 << 10

func printableStrings(b []byte) string {
	var runs []string
	start := -1
	flush := func(end int) {
		if start >= 0 && end-start >= 4 {
			runs = append(runs, string(b[start:end]))
		}
		start = -1
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c >= 32 && c != 127 || c == '\t' {
			if start < 0 {
				start = i
			}
		} else {
			flush(i)
		}
	}
	flush(len(b))
	// UTF-16LE / BE runs (Windows/PDF metadata text).
	for _, le := range []bool{true, false} {
		for _, offset := range []int{0, 1} {
			var cur []byte
			flush16 := func() {
				if len(cur) >= 4 {
					runs = append(runs, string(cur))
				}
				cur = nil
			}
			for i := offset; i+1 < len(b); i += 2 {
				var c, z byte
				if le {
					c, z = b[i], b[i+1]
				} else {
					z, c = b[i], b[i+1]
				}
				if z == 0 && c >= 32 && c != 127 {
					cur = append(cur, c)
				} else {
					flush16()
				}
			}
			flush16()
		}
	}
	joined := strings.Join(runs, "\n\n")
	if len(joined) > maxPrintableScanBytes {
		half := maxPrintableScanBytes / 2
		joined = joined[:half] + "\n\n" + joined[len(joined)-half:]
	}
	return joined
}

// binaryBlockingFinding filters printable-string findings: sensitive
// categories block/divert, but high-entropy heuristics and bare
// device/network identifier shapes (random printable runs in
// compressed data) do not unless a label sits next to them.
func binaryFindingAction(f detector.Finding, extracted string, opts Options) findingAction {
	if f.Category == detector.CatSecret {
		return actionBlock // includes JWT: cannot redact inside binary
	}
	if opts.BlockSet[f.Category] {
		return actionBlock
	}
	if f.Category == detector.CatSecretHeuristic {
		return actionIgnore
	}
	if f.Category == detector.CatIdentity {
		for _, p := range []string{"mac_", "uuid_", "ipv4_", "ipv6_", "device_uuid"} {
			if strings.HasPrefix(f.RuleID, p) {
				// Labelled identifier in metadata still counts.
				i := strings.Index(extracted, f.Value)
				if i < 0 {
					return actionIgnore
				}
				lo := i - 48
				if lo < 0 {
					lo = 0
				}
				ctx := strings.ToLower(extracted[lo:i])
				for _, label := range []string{"mac", "uuid", "guid", "ip", "address", "serial", "device"} {
					if strings.Contains(ctx, label) {
						return actionBlock
					}
				}
				return actionIgnore
			}
		}
	}
	if findingAllKnownVocab(f) {
		return actionIgnore
	}
	if opts.DivertMultimodal || opts.DivertSet[f.Category] {
		return actionDivert
	}
	if opts.RedactSet[f.Category] || classifyFinding(f, opts) != actionIgnore {
		if allowlistEnforced(opts) {
			return actionBlock
		}
		return actionIgnore // local-only: only BlockSet (secrets) blocks
	}
	return actionIgnore
}

// scanBinaryPayload scans printable strings + encoded forms in a
// decoded binary payload. Findings block or divert; the payload
// itself is never mutated.
func scanBinaryPayload(decoded []byte, parentKey string, eng *detector.Engine, opts Options, res *WalkResult) {
	if len(decoded) == 0 {
		return
	}
	extracted := printableStrings(decoded)
	if strings.TrimSpace(extracted) == "" {
		return
	}
	seen := map[string]bool{}
	added := 0
	findings := eng.Scan(extracted)
	findings = append(findings, encodedCandidateFindings(extracted, eng)...)
	for _, f := range findings {
		act := binaryFindingAction(f, extracted, opts)
		if act == actionIgnore {
			continue
		}
		key := f.Category + "\x00" + f.Value
		if seen[key] {
			continue
		}
		seen[key] = true
		switch act {
		case actionBlock:
			if added < 16 {
				res.BlockFindings = append(res.BlockFindings, f)
				noteBlockContext(res, parentKey)
				added++
			}
		case actionDivert:
			if res.DivertCategories == nil {
				res.DivertCategories = make(map[string]int)
			}
			res.DivertCategories[f.Category]++
		}
	}
}

// processBinaryPayload decodes (base64 / percent / raw) and scans a
// binary payload string. Returns the payload unchanged.
func processBinaryPayload(payload, encoding, parentKey string, eng *detector.Engine, opts Options, res *WalkResult) string {
	var decoded []byte
	switch encoding {
	case "base64":
		if !validBase64Payload(payload) || strings.Contains(payload, " ") &&
			rawDirectSensitive(payload, eng, opts) {
			// Not valid base64: scan the raw bytes so a plaintext
			// name/email in a base64 field still blocks/diverts
			// instead of leniently decoding to gibberish.
			decoded = []byte(payload)
			break
		}
		b, err := decodeBase64Payload(payload)
		if err != nil {
			decoded = []byte(payload)
		} else {
			decoded = b
		}
	case "percent":
		decoded = []byte(detector.LossyPercentDecode(payload))
	case "plain":
		decoded = []byte(payload)
	default: // sniff
		if b, err := decodeBase64Payload(payload); err == nil && len(b) > 0 {
			decoded = b
		} else {
			decoded = []byte(payload)
		}
	}
	beforeBlocks := len(res.BlockFindings)
	beforeDivert := divertTotal(res)
	scanBinaryPayload(decoded, parentKey, eng, opts, res)
	if encoding == "base64" && len(res.BlockFindings) == beforeBlocks &&
		divertTotal(res) == beforeDivert &&
		rawDirectSensitive(payload, eng, opts) {
		// Decoded bytes clean but the raw payload carries a direct
		// sensitive span: scan it raw too.
		scanBinaryPayload([]byte(payload), parentKey, eng, opts, res)
	}
	return payload
}

// processPayloadData handles inlineData.data / source.data strings.
func processPayloadData(s, parentKey string, readOnly bool, pc *payloadCtx, eng *detector.Engine, opts Options, res *WalkResult) string {
	if opts.StripMultimodal && isStrippablePayloadMime(pc.mime) {
		if readOnly {
			res.UnstrippedMultimodal++
		} else {
			scanStrippedForSecrets(s, parentKey, eng, opts, res)
			noteStripped(res, "data:"+SanitizeMimeKind(pc.mime))
			return strippedMultimodalPlaceholder
		}
	}
	res.HasMultimodal = true
	if pc.mime != "" {
		res.MultimodalKinds = appendUnique(res.MultimodalKinds, "data:"+SanitizeMimeKind(pc.mime))
	}
	if isTextualMime(pc.mime) {
		return processTextualPayload(s, pc.encoding, parentKey, readOnly, pc.explicitBase64, eng, opts, res)
	}
	return processBinaryPayload(s, pc.encoding, parentKey, eng, opts, res)
}

// processDataURI handles a data: URI string in any field.
func processDataURI(s, parentKey string, readOnly bool, eng *detector.Engine, opts Options, res *WalkResult) string {
	if opts.StripMultimodal {
		if mediaType, ok := dataURIMediaType(s); ok && isStrippableDataURI(s) {
			if readOnly {
				res.UnstrippedMultimodal++
			} else {
				scanStrippedForSecrets(s, parentKey, eng, opts, res)
				noteStripped(res, "data:"+SanitizeMimeKind(mediaType))
				return strippedMultimodalPlaceholder
			}
		}
	}
	comma := strings.Index(s, ",")
	header, payload := s, ""
	if comma >= 0 {
		header, payload = s[:comma], s[comma+1:]
	}
	rest := header[len("data:"):]
	segs := strings.Split(rest, ";")
	mediaType := strings.ToLower(strings.TrimSpace(segs[0]))
	isBase64 := false
	for _, seg := range segs[1:] {
		if strings.EqualFold(strings.TrimSpace(seg), "base64") {
			isBase64 = true
		}
	}
	// Mime vocabulary scan-and-pass: unknown clean mime passes and
	// counts; a name/entity/email/date in the mime blocks.
	if mediaType != "" && allowlistEnforced(opts) {
		blocked := false
		for _, f := range filterVocabFindings(mediaType, eng.Scan(mediaType)) {
			if vocabBlockingFinding(f, opts) {
				res.BlockFindings = append(res.BlockFindings, f)
				noteBlockContext(res, parentKey)
				blocked = true
			}
		}
		if blocked {
			return s
		}
		// Segment-boundary slug in the header (data:application/
		// x-jane;public;base64,...): a finding whose span crosses
		// a ';' pairs across segments and blocks, while a
		// within-segment parameter value keeps the scrub/redact
		// path below.
		for _, f := range filterVocabFindings(rest, eng.Scan(rest)) {
			if f.Start < 0 || f.End > len(rest) ||
				!strings.Contains(rest[f.Start:f.End], ";") {
				continue
			}
			if vocabBlockingFinding(f, opts) {
				res.BlockFindings = append(res.BlockFindings, f)
				noteBlockContext(res, parentKey)
				return s
			}
		}
		if !knownMimeBase(mediaType) {
			noteUnknownVocab(res, "mime")
		}
	}
	res.HasMultimodal = true
	res.MultimodalKinds = appendUnique(res.MultimodalKinds, "data:"+SanitizeMimeKind(mediaType))
	if comma < 0 {
		// No payload: header parameters are the only content.
		return scrubDataURIParams(s+",", parentKey, readOnly, eng, opts, res)
	}
	// Header parameters (name=, filename=, title=) scrub first.
	beforeBlocks := len(res.BlockFindings)
	beforeDivert := divertTotal(res)
	scrubbed := scrubDataURIParams(s, parentKey, readOnly, eng, opts, res)
	if len(res.BlockFindings) > beforeBlocks || divertTotal(res) > beforeDivert {
		return s
	}
	if scrubbed != s {
		// Re-split after param redaction; payload is unchanged.
		if i := strings.Index(scrubbed, ","); i >= 0 {
			header, payload = scrubbed[:i], scrubbed[i+1:]
		}
	}
	encoding := "percent"
	if isBase64 {
		encoding = "base64"
	}
	if isTextualMime(mediaType) {
		out := processTextualPayload(payload, encoding, parentKey, readOnly, isBase64, eng, opts, res)
		if len(res.BlockFindings) > beforeBlocks || divertTotal(res) > beforeDivert {
			return s
		}
		return header + "," + out
	}
	processBinaryPayload(payload, encoding, parentKey, eng, opts, res)
	if len(res.BlockFindings) > beforeBlocks || divertTotal(res) > beforeDivert {
		return s
	}
	return header + "," + payload
}

var (
	b64CandidateRe = regexp.MustCompile(`[A-Za-z0-9+/=_-]{14,}`)
	hexCandidateRe = regexp.MustCompile(`[0-9a-fA-F]{12,}`)
)

// encodedCandidateFindings scans base64/hex blobs embedded in binary
// printable strings, including blobs glued to a magic prefix
// (PNG + base64(name), %PDF + hex(email)) where the maximal-blob
// shadow scan decodes the wrong alignment. Bounded: blobs are
// truncated, alignment offsets are capped, and only mostly-printable
// decodings are scanned.
func encodedCandidateFindings(extracted string, eng *detector.Engine) []detector.Finding {
	var out []detector.Finding
	scanDecoded := func(b []byte) {
		if len(b) < 4 || !utf8.Valid(b) {
			return
		}
		printable := 0
		for _, r := range string(b) {
			if r >= 32 && r != 127 || r == '\n' || r == '\r' || r == '\t' {
				printable++
			}
		}
		if total := utf8.RuneCount(b); total == 0 ||
			float64(printable)/float64(total) < 0.85 {
			return
		}
		for _, f := range eng.Scan(string(b)) {
			f.FromShadow = true
			f.Start, f.End = -1, -1
			out = append(out, f)
		}
	}
	for _, blob := range b64CandidateRe.FindAllString(extracted, -1) {
		if len(blob) > 8192 {
			blob = blob[:8192]
		}
		maxOff := 16
		if len(blob)-14 < maxOff {
			maxOff = len(blob) - 14
		}
		for off := 0; off <= maxOff; off++ {
			if b, err := decodeBase64Payload(blob[off:]); err == nil {
				scanDecoded(b)
			}
		}
	}
	for _, blob := range hexCandidateRe.FindAllString(extracted, -1) {
		if len(blob) > 8192 {
			blob = blob[:8192]
		}
		for off := 0; off <= 1 && off < len(blob); off++ {
			h := blob[off:]
			if len(h)%2 != 0 {
				h = h[:len(h)-1]
			}
			if b, err := hex.DecodeString(h); err == nil {
				scanDecoded(b)
			}
		}
	}
	return out
}
