package schema

import (
	"strings"

	"github.com/Vibherpunk/airlock/internal/detector"
)

// Multimodal stripping (cloud_gated routes with allow_multimodal=false).
//
// Before this, a single image part in a long session hard-403ed every
// subsequent cloud_gated request, which pushed operators to set
// allow_multimodal=true and forward images unmasked. With
// Options.StripMultimodal the walker instead replaces each multimodal
// part with a plain text placeholder, so the request forwards with
// text masking unchanged and the image bytes never leave the machine.
//
// Security invariants:
//   - Stripped content is never forwarded in any form (no data URI,
//     no base64 payload, no remote image URL, no file reference).
//   - Secrets inside a stripped part still hard-block: the part is
//     secret-scanned (raw, percent-decoded, base64-decoded printable
//     strings, and encoded forms inside those) before replacement.
//     Non-secret findings inside the part do not block, because the
//     part is removed rather than forwarded.
//   - Anything multimodal that cannot be stripped (e.g. a data URI in
//     a read-only protocol field) increments UnstrippedMultimodal and
//     the caller still fails closed with 403.
//   - Textual data URIs (text/*, application/json, ...) are not
//     multimodal attachments: they keep the existing decode-scan-
//     redact path. image/svg+xml is an image and is stripped.

const strippedMultimodalPlaceholder = "[image removed by Airlock]"

// multimodalPartTypes are content-part type values that carry an
// attachment rather than text.
var multimodalPartTypes = map[string]bool{
	"image": true, "image_url": true, "input_image": true,
	"image_file": true, "document": true, "input_file": true,
	"input_audio": true, "audio": true, "file": true,
	"video": true, "input_video": true, "base64": true,
}

// multimodalValueKeys carry an attachment as their value inside an
// otherwise ordinary object (untyped image_url, b64_json, ...).
var multimodalValueKeys = map[string]bool{
	"image_url": true, "file_url": true, "audio_url": true,
	"video_url": true, "input_audio": true,
	"b64_json": true, "base64_data": true, "image_data": true,
	"audio_data": true, "file_data": true,
}

// geminiPartKeys carry an attachment inside a Gemini part object.
var geminiPartKeys = []string{"inlineData", "inline_data", "fileData", "file_data"}

// isStrippableMime reports whether a mime type denotes an attachment
// payload that must be stripped rather than text-scanned. Images are
// always stripped (including textual SVG); other textual types keep
// the decode-scan-redact path.
func isStrippableMime(mime string) bool {
	mime = strings.ToLower(strings.TrimSpace(strings.SplitN(mime, ";", 2)[0]))
	if mime == "" {
		return false // data: default is text/plain
	}
	if strings.HasPrefix(mime, "image/") {
		return true
	}
	return !isTextualMime(mime)
}

// dataURIMediaType extracts the lowercased media type from a data URI
// header. ok is false when s is not a data URI.
func dataURIMediaType(s string) (mediaType string, ok bool) {
	trimmed := strings.TrimSpace(s)
	if !strings.HasPrefix(strings.ToLower(trimmed), "data:") {
		return "", false
	}
	rest := trimmed[len("data:"):]
	if i := strings.Index(rest, ","); i >= 0 {
		rest = rest[:i]
	}
	mediaType = strings.ToLower(strings.TrimSpace(strings.SplitN(rest, ";", 2)[0]))
	return mediaType, true
}

// isStrippableDataURI reports whether a data URI carries an
// attachment payload. Known textual media types (text/*,
// application/json, ...) keep the decode-scan-redact path. Every
// other form strips: binary/image types, an empty media type
// (data:;base64,... / data:,... screenshot forms some clients
// emit), bare kinds without a slash (data:text,...), and unknown
// type names. Those forms previously set HasMultimodal and
// hard-403ed cloud_gated requests without ever being strippable.
func isStrippableDataURI(s string) bool {
	mediaType, ok := dataURIMediaType(s)
	if !ok {
		return false
	}
	return isStrippablePayloadMime(mediaType)
}

// isStrippablePayloadMime is isStrippableMime plus the malformed /
// underspecified mime forms above (empty, bare kind, unknown type).
func isStrippablePayloadMime(mime string) bool {
	mime = strings.ToLower(strings.TrimSpace(strings.SplitN(mime, ";", 2)[0]))
	if isStrippableMime(mime) {
		return true
	}
	if mime == "" {
		return true
	}
	typ, _, hasSlash := strings.Cut(mime, "/")
	if !hasSlash {
		return true
	}
	return !allowedMimeTypes[typ]
}

// stripTextPart builds the replacement content part. Responses-API
// input parts take input_text; chat/Anthropic parts take text.
func stripTextPart(partType string) map[string]any {
	if strings.HasPrefix(partType, "input_") {
		return map[string]any{"type": "input_text", "text": strippedMultimodalPlaceholder}
	}
	return map[string]any{"type": "text", "text": strippedMultimodalPlaceholder}
}

// noteStripped records one stripped part in the walk result.
func noteStripped(res *WalkResult, kind string) {
	res.HasMultimodal = true
	if kind != "" {
		res.MultimodalKinds = appendUnique(res.MultimodalKinds, kind)
	}
	res.StrippedMultimodal++
	res.Mutated = true
}

// scanStrippedForSecrets hard-blocks on BlockSet findings anywhere
// inside a part that is about to be stripped. Only block categories
// are recorded; redact-category content is removed with the part, so
// it must not block. Findings are capped so a hostile part cannot
// grow the audit record without bound.
func scanStrippedForSecrets(node any, parentKey string, eng *detector.Engine, opts Options, res *WalkResult) {
	if len(opts.BlockSet) == 0 {
		return
	}
	const maxStripBlockFindings = 16
	add := func(findings []detector.Finding) {
		for _, f := range findings {
			if !opts.BlockSet[f.Category] {
				continue
			}
			if len(res.BlockFindings) >= maxStripBlockFindings {
				return
			}
			res.BlockFindings = append(res.BlockFindings, f)
			noteBlockContext(res, parentKey)
		}
	}
	var walk func(n any, key string)
	walk = func(n any, key string) {
		switch v := n.(type) {
		case string:
			add(eng.Scan(v))
			if key != "" && !immutableProtocolKeys[key] {
				add(eng.Scan(key + "=" + v))
			}
			if strings.Contains(v, "%") {
				add(eng.Scan(detector.LossyPercentDecode(v)))
			}
			// Data URI payload: scan the decoded form too, so a
			// secret inside the attachment bytes blocks even when
			// the encoded form hides it from the raw scan.
			if _, isData := dataURIMediaType(v); isData {
				if comma := strings.Index(v, ","); comma >= 0 {
					payload := v[comma+1:]
					header := strings.ToLower(v[:comma])
					if strings.Contains(header, ";base64") {
						if b, err := decodeBase64Payload(payload); err == nil {
							extracted := printableStrings(b)
							add(eng.Scan(extracted))
							add(encodedCandidateFindings(extracted, eng))
						}
					} else {
						add(eng.Scan(detector.LossyPercentDecode(payload)))
					}
				}
			} else if len(v) >= 40 && validBase64Payload(v) {
				// Bare base64 attachment data (source.data,
				// inlineData.data): scan decoded printable strings.
				if b, err := decodeBase64Payload(v); err == nil && len(b) > 0 {
					extracted := printableStrings(b)
					add(eng.Scan(extracted))
					add(encodedCandidateFindings(extracted, eng))
				}
			}
		case []any:
			for _, item := range v {
				walk(item, key)
			}
		case map[string]any:
			for k, val := range v {
				add(eng.Scan(k))
				walk(val, k)
			}
		}
	}
	walk(node, parentKey)
}

// mimeSibling returns the first mime-typed sibling value in m and the
// key it came from.
func mimeSibling(m map[string]any) (mime, key string) {
	for _, mk := range []string{"mimeType", "mime_type", "media_type", "mediaType", "content_type", "contentType", "mime"} {
		if v, ok := m[mk].(string); ok && strings.TrimSpace(v) != "" {
			return strings.ToLower(strings.TrimSpace(strings.SplitN(v, ";", 2)[0])), mk
		}
	}
	return "", ""
}

// tryStripMultimodalPart reports whether m is a multimodal content
// part that can be replaced wholesale with a text placeholder. It
// secret-scans the part before replacing it. readOnly parts are
// never stripped (replacing a protocol field would corrupt it); the
// caller counts those as unstripped and fails closed.
func tryStripMultimodalPart(m map[string]any, parentKey string, readOnly bool, eng *detector.Engine, opts Options, res *WalkResult) (any, bool) {
	if !opts.StripMultimodal || readOnly {
		return nil, false
	}
	// A schema definition ({"type":"file","properties":{...}}) is not
	// a content part; leave it to the caller's fail-closed path
	// rather than corrupting a tool schema.
	if _, ok := m["properties"]; ok {
		return nil, false
	}
	if _, ok := m["input_schema"]; ok {
		return nil, false
	}
	partType, _ := m["type"].(string)
	partTypeLower := strings.ToLower(strings.TrimSpace(partType))

	// Typed attachment part: OpenAI image_url/input_image/input_file/
	// input_audio, Anthropic image/document with source, etc.
	if multimodalPartTypes[partTypeLower] {
		scanStrippedForSecrets(m, parentKey, eng, opts, res)
		noteStripped(res, partTypeLower)
		return stripTextPart(partTypeLower), true
	}

	// Gemini part: {inlineData:{mimeType,data}} / {fileData:{...}}.
	for _, k := range geminiPartKeys {
		if _, ok := m[k]; ok {
			scanStrippedForSecrets(m, parentKey, eng, opts, res)
			noteStripped(res, k)
			// Preserve sibling text if the part carried both.
			if text, ok := m["text"].(string); ok && strings.TrimSpace(text) != "" {
				// The sibling text still needs normal masking;
				// route it through processString.
				masked := processString(text, "text", false, nil, eng, opts, res)
				return map[string]any{"text": masked + " " + strippedMultimodalPlaceholder}, true
			}
			return map[string]any{"text": strippedMultimodalPlaceholder}, true
		}
	}

	// Untyped Anthropic-style source: {source:{type:base64|url|file,
	// media_type, data|url}}.
	if src, ok := m["source"].(map[string]any); ok {
		if st, ok := src["type"].(string); ok {
			switch strings.ToLower(strings.TrimSpace(st)) {
			case "base64", "url", "file":
				if mime, _ := mimeSibling(src); mime == "" || isStrippableMime(mime) {
					scanStrippedForSecrets(m, parentKey, eng, opts, res)
					noteStripped(res, "source:"+strings.ToLower(strings.TrimSpace(st)))
					return stripTextPart(""), true
				}
			}
		}
	}

	// Generic mime+payload object: {mimeType:"image/png", data:"..."}
	// or {media_type:"application/pdf", url:"..."}.
	if mime, mimeKey := mimeSibling(m); mime != "" && isStrippablePayloadMime(mime) {
		for _, pk := range []string{"data", "url", "uri", "fileUri", "file_uri"} {
			if v, ok := m[pk]; ok {
				if s, isStr := v.(string); isStr && s == strippedMultimodalPlaceholder {
					continue
				}
				scanStrippedForSecrets(m, parentKey, eng, opts, res)
				noteStripped(res, mimeKey+":"+SanitizeMimeKind(mime))
				if mimeKey == "mimeType" || mimeKey == "mime_type" {
					return map[string]any{"text": strippedMultimodalPlaceholder}, true
				}
				return stripTextPart(""), true
			}
		}
	}
	return nil, false
}

// stripMultimodalValueKey handles attachment values inside an
// otherwise ordinary object (untyped image_url/file_url/b64_json/...).
// It secret-scans the value and replaces it with the placeholder.
// Reports whether k was handled.
func stripMultimodalValueKey(m map[string]any, k string, readOnly bool, eng *detector.Engine, opts Options, res *WalkResult) bool {
	if !opts.StripMultimodal || readOnly || !multimodalValueKeys[k] {
		return false
	}
	val, ok := m[k]
	if !ok {
		return false
	}
	if s, isStr := val.(string); isStr && s == strippedMultimodalPlaceholder {
		return true
	}
	scanStrippedForSecrets(val, k, eng, opts, res)
	noteStripped(res, k)
	m[k] = strippedMultimodalPlaceholder
	return true
}

// hasUnstrippedMultimodalMarker reports whether a walked object still
// carries an attachment marker that stripping did not remove. Only
// the object's own keys are checked; nested objects count themselves.
func hasUnstrippedMultimodalMarker(m map[string]any) bool {
	if t, ok := m["type"].(string); ok && multimodalPartTypes[strings.ToLower(strings.TrimSpace(t))] {
		return true
	}
	for _, k := range geminiPartKeys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	for k := range multimodalValueKeys {
		if v, ok := m[k]; ok {
			if s, isStr := v.(string); !isStr || s != strippedMultimodalPlaceholder {
				return true
			}
		}
	}
	if src, ok := m["source"].(map[string]any); ok {
		if st, ok := src["type"].(string); ok {
			switch strings.ToLower(strings.TrimSpace(st)) {
			case "base64", "url", "file":
				if mime, _ := mimeSibling(src); mime == "" || isStrippableMime(mime) {
					return true
				}
			}
		}
	}
	if mime, _ := mimeSibling(m); mime != "" && isStrippablePayloadMime(mime) {
		for _, pk := range []string{"data", "url", "uri", "fileUri", "file_uri"} {
			if v, ok := m[pk]; ok {
				if s, isStr := v.(string); !isStr || s != strippedMultimodalPlaceholder {
					return true
				}
			}
		}
		// Attachment bytes under a nonstandard key beside a binary
		// mime label: any long string value is suspect.
		for k, v := range m {
			if isMimeKey(k) {
				continue
			}
			if s, isStr := v.(string); isStr && len(s) >= 40 && s != strippedMultimodalPlaceholder {
				return true
			}
		}
	}
	return false
}
