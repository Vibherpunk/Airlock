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
	// DivertCategories counts shadow findings whose category is in
	// Options.DivertSet: the walker does not block or redact them; it signals
	// the caller (proxy) to route the original payload to the local backend.
	DivertCategories map[string]int
	// ShadowCategories counts non-block shadow findings that were degraded
	// to whole-value redaction (audit/metrics parity with RedactedCategories).
	ShadowCategories map[string]int
	HasMultimodal    bool
	MultimodalKinds  []string
	Mutated          bool
}

// Options controls what categories hard-block vs. reversibly redact during AST traversal.
type Options struct {
	BlockSet  map[string]bool
	RedactSet map[string]bool
	// DivertSet lists categories whose shadow findings signal a local divert
	// instead of blocking or redacting. May be nil (behaves as empty).
	DivertSet map[string]bool
	Session   *vault.Session
}

var immutableProtocolKeys = map[string]bool{
	"model":             true,
	"role":              true,
	"type":              true,
	"tool_call_id":      true,
	"tool_use_id":       true,
	"call_id":           true,
	"finish_reason":     true,
	"stop_reason":       true,
	"signature":         true,
	"encrypted_content": true,
	"cache_control":     true,
	"response_format":   true,
	"encoding_format":   true,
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
		DivertCategories:   make(map[string]int),
		ShadowCategories:   make(map[string]int),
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

// RehydrateJSON recursively restores AIRLOCK_* tokens inside string values, object keys,
// and JSON-encoded tool `arguments` strings of a JSON response (thinking/reasoning text
// included; signature/encrypted_content are opaque and untouched), preserving 64-bit
// integer precision.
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
		// Signed/opaque fields never carry vault tokens; thinking/reasoning
		// text does (it was scrubbed on egress) and rehydrates like text.
		if parentKey == "signature" || parentKey == "encrypted_content" {
			return v
		}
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
		out := make(map[string]any, len(v))
		for k, val := range v {
			childUser := insideUserData || k == "input" || k == "args" || k == "arguments" || k == "response"
			// Keys renamed on egress (jane_public -> AIRLOCK_PERSON_01) restore here.
			newKey := sess.Rehydrate(k)
			if _, exists := out[newKey]; exists && newKey != k {
				newKey = k
			}
			out[newKey] = rehydrateNode(val, k, insideThinking, childUser, sess)
		}
		return out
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

		// Thinking/reasoning/tool blocks are scrubbed like every other content
		// type (round 2): no read-only exemption for thinking text. Only the
		// cryptographic signature and opaque encrypted payloads stay untouched,
		// and a signature whose block was mutated is dropped rather than
		// forwarded invalid. redacted_thinking.data is provider-encrypted
		// (no plaintext to scrub); it is still secret-scanned.
		blockType, _ := v["type"].(string)
		isThinkingBlock := !insideUserData && (blockType == "thinking" || blockType == "redacted_thinking")
		origThinking, _ := v["thinking"].(string)
		origText, _ := v["text"].(string)

		isToolSchemaDef := parentKey == "tools" || parentKey == "function" ||
			parentKey == "functionCall" || parentKey == "functionResponse" || parentKey == "functionDeclarations"

		// Deterministic sorted key traversal preserves prompt caching & token numbering stability.
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		for _, k := range keys {
			val, present := v[k]
			if !present {
				continue
			}

			// Keys are scrubbed too: a key containing PII (jane_public,
			// janePublic, an email) is renamed to its vault token and restored
			// on rehydration; block-category keys still fail closed.
			newKey := processKey(k, eng, opts, res)

			childReadOnly := readOnly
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
			if isThinkingBlock && blockType == "redacted_thinking" && k == "data" {
				childReadOnly = true
			}

			walked := walkNode(val, k, childReadOnly, childUserData, eng, opts, res)
			if newKey != k {
				delete(v, k)
				candidate := newKey
				for i := 2; ; i++ {
					if _, exists := v[candidate]; !exists {
						break
					}
					candidate = newKey + "_" + string(rune('0'+i))
					if i > 9 {
						candidate = newKey + "_x"
						break
					}
				}
				v[candidate] = walked
				res.Mutated = true
			} else {
				v[k] = walked
			}
		}

		if isThinkingBlock {
			newThinking, _ := v["thinking"].(string)
			newText, _ := v["text"].(string)
			if newThinking != origThinking || newText != origText {
				if _, hasSig := v["signature"]; hasSig {
					delete(v, "signature")
					res.Mutated = true
				}
			}
		}
		return v

	default:
		return node
	}
}

// findingAction is the per-finding policy decision made by classifyFinding.
type findingAction int

const (
	actionIgnore findingAction = iota
	actionBlock
	actionDivert
	actionShadowRedact
	actionRedact
)

// classifyFinding applies the single classification rule for one finding, in
// strict order (the order is the security argument — do not reorder):
//  1. BlockSet category -> block (secrets hard-block in every form).
//  2. Shadow finding in DivertSet -> divert signal (no block, no redact).
//  3. Shadow finding in RedactSet -> whole-value redaction (no span exists).
//  4. Direct finding in RedactSet -> span redaction.
//  5. Otherwise -> ignore.
func classifyFinding(f detector.Finding, opts Options) findingAction {
	if opts.BlockSet[f.Category] {
		return actionBlock
	}
	if f.FromShadow {
		if opts.DivertSet[f.Category] {
			return actionDivert
		}
		if opts.RedactSet[f.Category] {
			return actionShadowRedact
		}
		return actionIgnore
	}
	if opts.RedactSet[f.Category] {
		return actionRedact
	}
	return actionIgnore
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

	// Defensive init: InspectAndSanitize initialises these, but never panic
	// on a hand-built WalkResult.
	if res.DivertCategories == nil {
		res.DivertCategories = make(map[string]int)
	}
	if res.ShadowCategories == nil {
		res.ShadowCategories = make(map[string]int)
	}

	// 1. CRITICAL SECURITY INVARIANT: Scan the ORIGINAL unmutated string FIRST for BlockSet findings
	//    (before ReplaceKnown can alter any secret substring!).
	//    Classification order (do not reorder — the order is the security argument):
	//    BlockSet first, then shadow+divert, then shadow+redact, then direct redact.
	origFindings := eng.Scan(s)
	var origRedact []detector.Finding
	var shadowDivert, shadowRedact bool
	var shadowCat, shadowRule string
	noteShadow := func(f detector.Finding, act findingAction) {
		switch act {
		case actionDivert:
			res.DivertCategories[f.Category]++
			shadowDivert = true
		case actionShadowRedact:
			res.ShadowCategories[f.Category]++
			if !shadowRedact {
				shadowCat, shadowRule = f.Category, f.RuleID
			}
			shadowRedact = true
		}
	}
	for _, f := range origFindings {
		switch act := classifyFinding(f, opts); act {
		case actionBlock:
			res.BlockFindings = append(res.BlockFindings, f)
		case actionDivert, actionShadowRedact:
			noteShadow(f, act)
		case actionRedact:
			origRedact = append(origRedact, f)
		}
	}
	// 2. Also run contextual scan on `parentKey=s` so structured JSON objects like
	//    {"aws_secret_access_key": "...", "db_password": "...", "mrn": "99482104", "resourceType": "Patient"} are caught!
	var ctxRedactCat, ctxRedactRule string
	if parentKey != "" && !immutableProtocolKeys[parentKey] {
		for _, f := range eng.Scan(parentKey + "=" + s) {
			switch act := classifyFinding(f, opts); act {
			case actionBlock:
				res.BlockFindings = append(res.BlockFindings, f)
			case actionDivert, actionShadowRedact:
				if !readOnly {
					noteShadow(f, act)
				}
			case actionRedact:
				if !readOnly && ctxRedactCat == "" {
					ctxRedactCat, ctxRedactRule = f.Category, f.RuleID
				}
			}
		}
	}
	if len(res.BlockFindings) > 0 {
		return s
	}

	// A diverted string is forwarded to the local backend in its original
	// form by the caller: do not redact it here, and do not fail closed just
	// because this string itself cannot be redacted.
	if shadowDivert {
		return s
	}

	// If the string cannot be redacted (read-only or no session), content
	// that only exists in shadow form — or that matched only via context —
	// still fails closed: there is no safe way to forward it to the cloud.
	if readOnly || opts.Session == nil || len(opts.RedactSet) == 0 {
		if shadowRedact {
			res.BlockFindings = append(res.BlockFindings, detector.Finding{RuleID: shadowRule, Category: shadowCat, Value: s})
		} else if ctxRedactCat != "" {
			res.BlockFindings = append(res.BlockFindings, detector.Finding{RuleID: ctxRedactRule, Category: ctxRedactCat, Value: s})
		}
		return s
	}

	// A shadow finding has no span in the original string (Start=-1), so it
	// cannot be span-redacted: degrade to whole-value vault redaction, the
	// same treatment as a contextual-only hit below. This subsumes any
	// direct spans in the same string.
	if shadowRedact {
		res.RedactedCount++
		res.RedactedRules[shadowRule]++
		res.RedactedCategories[shadowCat]++
		res.Mutated = true
		return opts.Session.GetOrCreate(shadowCat, s)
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

// processKey scrubs an object key. Block-category content fails closed;
// redact-category spans are renamed to vault tokens (restored by
// RehydrateJSON); shadow-only redact content fails closed because there is
// no span to rename. Protocol keys still get the block scan.
func processKey(k string, eng *detector.Engine, opts Options, res *WalkResult) string {
	if k == "" || (len(opts.BlockSet) == 0 && len(opts.RedactSet) == 0) {
		return k
	}
	var redact []detector.Finding
	for _, f := range eng.Scan(k) {
		switch act := classifyFinding(f, opts); act {
		case actionBlock:
			res.BlockFindings = append(res.BlockFindings, f)
		case actionDivert, actionShadowRedact:
			// No span / divert semantics for a key: fail closed.
			res.BlockFindings = append(res.BlockFindings, f)
		case actionRedact:
			redact = append(redact, f)
		}
	}
	if len(res.BlockFindings) > 0 || len(redact) == 0 {
		if opts.Session != nil && len(opts.RedactSet) > 0 {
			if replaced := opts.Session.ReplaceKnown(k); replaced != k {
				return replaced
			}
		}
		return k
	}
	if opts.Session == nil {
		for _, f := range redact {
			res.BlockFindings = append(res.BlockFindings, f)
		}
		return k
	}
	merged := detector.MergeNonOverlappingSpans(redact, k)
	var b strings.Builder
	cursor := 0
	for _, f := range merged {
		if f.Start < cursor || f.End > len(k) {
			continue
		}
		b.WriteString(k[cursor:f.Start])
		b.WriteString(opts.Session.GetOrCreate(f.Category, f.Value))
		cursor = f.End
		res.RedactedCount++
		res.RedactedRules[f.RuleID]++
		res.RedactedCategories[f.Category]++
		res.Mutated = true
	}
	b.WriteString(k[cursor:])
	return b.String()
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
