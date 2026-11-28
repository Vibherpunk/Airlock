package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/Vibherpunk/airlock/internal/detector"
	"github.com/Vibherpunk/airlock/internal/vault"
)

// WalkResult summarizes everything found while inspecting an outbound LLM JSON payload.
type WalkResult struct {
	BlockFindings      []detector.Finding
	RedactedCount      int
	RedactedRules      map[string]int
	RedactedCategories map[string]int
	HasMultimodal      bool
	MultimodalKinds    []string
	Mutated            bool
}

// Options controls what categories hard-block vs. reversibly redact during AST traversal.
type Options struct {
	BlockSet  map[string]bool
	RedactSet map[string]bool
	Session   *vault.Session
}

var immutableProtocolKeys = map[string]bool{
	"model":           true,
	"role":            true,
	"type":            true,
	"tool_call_id":    true,
	"tool_use_id":     true,
	"call_id":         true,
	"finish_reason":   true,
	"stop_reason":     true,
	"signature":       true,
	"thinking":        true,
	"cache_control":   true,
	"response_format": true,
	"encoding_format": true,
}

// InspectAndSanitize strictly parses JSON (rejecting duplicate object keys and trailing garbage,
// preserving 64-bit numbers via json.Number), walks the entire AST deterministically in sorted
// key order, scans keys + numbers + key=value context + embedded JSON tool arguments, and ALWAYS
// re-marshals the canonical inspected AST (never forwarding unparsed raw bytes).
func InspectAndSanitize(rawJSON []byte, eng *detector.Engine, opts Options) ([]byte, *WalkResult, error) {
	root, err := decodeStrictJSON(rawJSON)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid JSON payload: %w", err)
	}
	res := &WalkResult{
		RedactedRules:      make(map[string]int),
		RedactedCategories: make(map[string]int),
	}
	mutatedRoot := walkNode(root, "", false, false, eng, opts, res)
	if len(res.BlockFindings) > 0 {
		return nil, res, nil
	}
	out, err := marshalNoEscapeHTML(mutatedRoot)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal sanitized JSON: %w", err)
	}
	return out, res, nil
}

// RehydrateJSON recursively restores AIRLOCK_* tokens inside string values (and inside
// JSON-encoded tool `arguments` strings) of a JSON response, preserving signed thinking blocks
// and 64-bit integer precision.
func RehydrateJSON(rawJSON []byte, sess *vault.Session) ([]byte, error) {
	if sess == nil || !sess.HasTokens() {
		return rawJSON, nil
	}
	dec := json.NewDecoder(bytes.NewReader(rawJSON))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, err
	}
	rehydrated := rehydrateNode(root, "", false, false, sess)
	return marshalNoEscapeHTML(rehydrated)
}

func rehydrateNode(node any, parentKey string, insideThinking bool, insideUserData bool, sess *vault.Session) any {
	switch v := node.(type) {
	case string:
		if insideThinking || (!insideUserData && (parentKey == "signature" || parentKey == "thinking")) {
			return v
		}
		// If this is a JSON-encoded string (e.g. OpenAI tool_calls[].function.arguments),
		// parse inner JSON, rehydrate its strings, and re-marshal so quotes/newlines never corrupt inner JSON!
		if parentKey == "arguments" {
			if inner, err := RehydrateJSON([]byte(v), sess); err == nil {
				return string(inner)
			}
			return sess.RehydrateJSONFragment(v)
		}
		return sess.Rehydrate(v)
	case []any:
		for i, item := range v {
			v[i] = rehydrateNode(item, parentKey, insideThinking, insideUserData, sess)
		}
		return v
	case map[string]any:
		isThinking := insideThinking
		if !insideUserData {
			if t, ok := v["type"].(string); ok && (t == "thinking" || t == "redacted_thinking") {
				isThinking = true
			}
		}
		for k, val := range v {
			childUser := insideUserData || k == "input" || k == "args" || k == "arguments" || k == "response"
			v[k] = rehydrateNode(val, k, isThinking, childUser, sess)
		}
		return v
	default:
		return node
	}
}

func walkNode(node any, parentKey string, readOnly bool, insideUserData bool, eng *detector.Engine, opts Options, res *WalkResult) any {
	switch v := node.(type) {
	case string:
		// If this is a JSON-encoded tool argument string (OpenAI tool_calls[].function.arguments),
		// parse and inspect/sanitize the inner JSON AST so escapes & key=value context are caught!
		if parentKey == "arguments" && looksLikeJSONObjectOrArray(v) {
			if inner, err := decodeStrictJSON([]byte(v)); err == nil {
				mutInner := walkNode(inner, "", readOnly, true, eng, opts, res)
				if len(res.BlockFindings) > 0 {
					return v
				}
				if b, err := marshalNoEscapeHTML(mutInner); err == nil {
					if string(b) != v {
						res.Mutated = true
					}
					return string(b)
				}
			}
		}
		return processString(v, parentKey, readOnly, eng, opts, res)

	case json.Number:
		// Scan JSON numbers (including key=value context like {"ssn": 412345678, "card": 4532...})
		// for both BlockSet and RedactSet findings.
		numStr := v.String()
		scanReadOnlyForBlocks(numStr, eng, opts, res)
		if parentKey != "" {
			scanReadOnlyForBlocks(parentKey+"="+numStr, eng, opts, res)
		}
		if len(res.BlockFindings) > 0 {
			return v
		}
		// Check RedactSet on number or parentKey=number.
		var redactCat, redactRule string
		for _, f := range eng.Scan(numStr) {
			if opts.RedactSet[f.Category] {
				redactCat, redactRule = f.Category, f.RuleID
				break
			}
		}
		if redactCat == "" && parentKey != "" && !immutableProtocolKeys[parentKey] {
			for _, f := range eng.Scan(parentKey + "=" + numStr) {
				if opts.RedactSet[f.Category] {
					redactCat, redactRule = f.Category, f.RuleID
					break
				}
			}
		}
		if redactCat != "" {
			if !readOnly && opts.Session != nil {
				res.RedactedCount++
				res.RedactedRules[redactRule]++
				res.RedactedCategories[redactCat]++
				res.Mutated = true
				return opts.Session.GetOrCreate(redactCat, numStr)
			}
			res.BlockFindings = append(res.BlockFindings, detector.Finding{RuleID: redactRule, Category: redactCat, Value: numStr})
		}
		return v

	case []any:
		for i, item := range v {
			v[i] = walkNode(item, parentKey, readOnly, insideUserData, eng, opts, res)
		}
		return v

	case map[string]any:
		detectMultimodal(v, res)

		// ONLY treat real top-level/content-block Anthropic thinking objects as read-only.
		// Never let an arbitrary user-data key named "signature" disable redaction!
		nodeReadOnly := readOnly
		if !insideUserData {
			if t, ok := v["type"].(string); ok && (t == "thinking" || t == "redacted_thinking") {
				nodeReadOnly = true
			}
		}

		isToolSchemaDef := parentKey == "tools" || parentKey == "function" ||
			parentKey == "functionCall" || parentKey == "functionResponse" || parentKey == "functionDeclarations"

		// Deterministic sorted key traversal preserves prompt caching & token numbering stability.
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		for _, k := range keys {
			val := v[k]

			// Always scan object keys themselves for sensitive leaks (e.g. {"412-34-5678": true}).
			scanReadOnlyForSensitive(k, eng, opts, res)

			childReadOnly := nodeReadOnly
			childUserData := insideUserData
			if k == "input" || k == "args" || k == "arguments" || k == "response" || k == "metadata" {
				childUserData = true
			}

			if !childUserData {
				if immutableProtocolKeys[k] {
					childReadOnly = true
				}
				if (k == "name" || k == "id") && (isToolSchemaDef || isProtocolEnvelope(v)) {
					childReadOnly = true
				}
			}

			v[k] = walkNode(val, k, childReadOnly, childUserData, eng, opts, res)
		}
		return v

	default:
		return node
	}
}

func processString(s string, parentKey string, readOnly bool, eng *detector.Engine, opts Options, res *WalkResult) string {
	if s == "" {
		return s
	}

	// Case-insensitive data: URI multimodal detection (images, PDFs, audio, video, binary).
	ls := strings.ToLower(strings.TrimSpace(s))
	if strings.HasPrefix(ls, "data:image/") ||
		strings.HasPrefix(ls, "data:application/pdf") ||
		strings.HasPrefix(ls, "data:audio/") ||
		strings.HasPrefix(ls, "data:video/") ||
		strings.HasPrefix(ls, "data:application/octet-stream") {
		res.HasMultimodal = true
		res.MultimodalKinds = appendUnique(res.MultimodalKinds, strings.SplitN(ls, ";", 2)[0])
		// Still scan raw string for secrets in case something was embedded before base64/comma.
		scanReadOnlyForBlocks(s, eng, opts, res)
		return s
	}

	// 1. CRITICAL SECURITY INVARIANT: Scan the ORIGINAL unmutated string FIRST for BlockSet findings
	//    (before ReplaceKnown can alter any secret substring!).
	origFindings := eng.Scan(s)
	var origRedact []detector.Finding
	for _, f := range origFindings {
		if opts.BlockSet[f.Category] {
			res.BlockFindings = append(res.BlockFindings, f)
			continue
		}
		if f.FromShadow && opts.RedactSet[f.Category] {
			// Obfuscated shadow encodings (Unicode Cf, %XX, base64) must fail closed.
			res.BlockFindings = append(res.BlockFindings, f)
			continue
		}
		if !f.FromShadow && opts.RedactSet[f.Category] {
			origRedact = append(origRedact, f)
		}
	}
	// 2. Also run contextual scan on `parentKey=s` so structured JSON objects like
	//    {"aws_secret_access_key": "...", "db_password": "...", "mrn": "99482104", "resourceType": "Patient"} are caught!
	var ctxRedactCat, ctxRedactRule string
	if parentKey != "" && !immutableProtocolKeys[parentKey] {
		for _, f := range eng.Scan(parentKey + "=" + s) {
			if opts.BlockSet[f.Category] || (f.FromShadow && opts.RedactSet[f.Category]) {
				res.BlockFindings = append(res.BlockFindings, f)
			} else if opts.RedactSet[f.Category] && ctxRedactCat == "" {
				ctxRedactCat, ctxRedactRule = f.Category, f.RuleID
			}
		}
	}
	if len(res.BlockFindings) > 0 {
		return s
	}

	// If field is read-only or no redaction configured, block any contextual RedactSet hit.
	if readOnly || opts.Session == nil || len(opts.RedactSet) == 0 {
		if ctxRedactCat != "" {
			res.BlockFindings = append(res.BlockFindings, detector.Finding{RuleID: ctxRedactRule, Category: ctxRedactCat, Value: s})
		}
		return s
	}

	// If the entire JSON string value was matched via parentKey=s context (e.g. {"mrn":"99482104"}),
	// redact the entire value directly when no inner span already covers it.
	if ctxRedactCat != "" && len(origRedact) == 0 {
		res.RedactedCount++
		res.RedactedRules[ctxRedactRule]++
		res.RedactedCategories[ctxRedactCat]++
		res.Mutated = true
		return opts.Session.GetOrCreate(ctxRedactCat, s)
	}

	// 3. Redact spans found on the original unmutated string BEFORE ReplaceKnown so
	//    vaulted entity tokens (e.g. AIRLOCK_ENT_01) never mask surrounding assignments.
	working := s
	if len(origRedact) > 0 {
		merged := detector.MergeNonOverlappingSpans(origRedact, working)
		if len(merged) > 0 {
			var b strings.Builder
			b.Grow(len(working) + len(merged)*16)
			cursor := 0
			for _, f := range merged {
				if f.Start < cursor || f.End > len(working) {
					continue
				}
				b.WriteString(working[cursor:f.Start])
				tok := opts.Session.GetOrCreate(f.Category, f.Value)
				b.WriteString(tok)
				cursor = f.End
				res.RedactedCount++
				res.RedactedRules[f.RuleID]++
				res.RedactedCategories[f.Category]++
				res.Mutated = true
			}
			b.WriteString(working[cursor:])
			working = b.String()
		}
	}

	// 4. Apply previously vaulted redactions via single-pass Replacer for multi-turn consistency.
	if replaced := opts.Session.ReplaceKnown(working); replaced != working {
		working = replaced
		res.Mutated = true
	}
	return working
}

func scanReadOnlyForBlocks(s string, eng *detector.Engine, opts Options, res *WalkResult) {
	if s == "" || len(opts.BlockSet) == 0 {
		return
	}
	for _, f := range eng.Scan(s) {
		if opts.BlockSet[f.Category] {
			res.BlockFindings = append(res.BlockFindings, f)
		}
	}
}

func scanReadOnlyForSensitive(s string, eng *detector.Engine, opts Options, res *WalkResult) {
	if s == "" || (len(opts.BlockSet) == 0 && len(opts.RedactSet) == 0) {
		return
	}
	for _, f := range eng.Scan(s) {
		if opts.BlockSet[f.Category] || opts.RedactSet[f.Category] {
			res.BlockFindings = append(res.BlockFindings, f)
		}
	}
}

func detectMultimodal(m map[string]any, res *WalkResult) {
	if t, ok := m["type"].(string); ok {
		switch strings.ToLower(t) {
		case "image", "image_url", "input_image", "image_file", "document", "input_file",
			"input_audio", "audio", "file", "video", "input_video", "base64":
			res.HasMultimodal = true
			res.MultimodalKinds = appendUnique(res.MultimodalKinds, t)
		}
	}
	for _, k := range []string{"inlineData", "inline_data", "fileData", "file_data", "image_url", "file_url", "audio_url", "video_url"} {
		if _, ok := m[k]; ok {
			res.HasMultimodal = true
			res.MultimodalKinds = appendUnique(res.MultimodalKinds, k)
		}
	}
	if mt, ok := m["mimeType"].(string); ok && !strings.HasPrefix(strings.ToLower(mt), "text/") {
		res.HasMultimodal = true
		res.MultimodalKinds = appendUnique(res.MultimodalKinds, "mimeType:"+mt)
	}
	if mt, ok := m["media_type"].(string); ok && !strings.HasPrefix(strings.ToLower(mt), "text/") {
		res.HasMultimodal = true
		res.MultimodalKinds = appendUnique(res.MultimodalKinds, "media_type:"+mt)
	}
	if src, ok := m["source"].(map[string]any); ok {
		if st, ok := src["type"].(string); ok && (st == "url" || st == "base64" || st == "file") {
			res.HasMultimodal = true
			res.MultimodalKinds = appendUnique(res.MultimodalKinds, "source:"+st)
		}
	}
}

func isProtocolEnvelope(m map[string]any) bool {
	if _, ok := m["role"]; ok {
		return true
	}
	if _, ok := m["type"]; ok {
		return true
	}
	if _, ok := m["input_schema"]; ok {
		return true
	}
	if _, ok := m["parameters"]; ok {
		return true
	}
	return false
}

func looksLikeJSONObjectOrArray(s string) bool {
	t := strings.TrimSpace(s)
	return (strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}")) ||
		(strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]"))
}

// decodeStrictJSON decodes JSON with UseNumber() while rejecting duplicate object keys
// and trailing non-whitespace bytes (defeats duplicate-key parser-differential attacks).
func decodeStrictJSON(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	val, err := parseJSONValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected trailing tokens after JSON root")
	}
	return val, nil
}

const maxJSONDepth = 128

func parseJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, errors.New("JSON nesting depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		m := make(map[string]any)
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			k, ok := kTok.(string)
			if !ok {
				return nil, errors.New("expected string key in JSON object")
			}
			if _, exists := m[k]; exists {
				return nil, fmt.Errorf("duplicate JSON key %q rejected (fail-closed)", k)
			}
			v, err := parseJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			m[k] = v
		}
		// consume '}'
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return m, nil
	case '[':
		arr := make([]any, 0)
		for dec.More() {
			v, err := parseJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		// consume ']'
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

func marshalNoEscapeHTML(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}
