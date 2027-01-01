package schema

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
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
	BlockFindings []detector.Finding
	// BlockContexts counts block findings by parent key. Keys are
	// sanitized by noteBlockContext (allowlisted protocol keys verbatim,
	// anything else hashed) because parent keys are client-controlled and
	// this map is merged into the audit log's rule counts.
	BlockContexts      map[string]int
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
	// StrippedMultimodal counts attachment parts replaced with a text
	// placeholder under Options.StripMultimodal.
	StrippedMultimodal int
	// UnstrippedMultimodal counts attachment markers that stripping
	// could not remove (e.g. in read-only protocol fields). Callers
	// that strip must still fail closed when this is non-zero.
	UnstrippedMultimodal int
	Mutated              bool
	// UnknownVocabPassed counts unknown-but-clean mime/type/model
	// values that passed under scan-and-pass inversion, by kind
	// ("mime"/"type"/"model"). Fixed keys only; the values
	// themselves never enter audit.
	UnknownVocabPassed map[string]int
}

// Options controls what categories hard-block vs. reversibly redact during AST traversal.
type Options struct {
	BlockSet  map[string]bool
	RedactSet map[string]bool
	// DivertSet lists categories whose shadow findings signal a local divert
	// instead of blocking or redacting. May be nil (behaves as empty).
	DivertSet map[string]bool
	// DivertMultimodal signals that the caller routes multimodal
	// payloads to the local backend (auto mode without
	// allow_multimodal): sensitive findings inside binary payloads
	// divert instead of blocking.
	DivertMultimodal bool
	// StripMultimodal replaces multimodal attachment parts with a
	// text placeholder instead of forwarding or blocking them
	// (cloud_gated workflows with allow_multimodal=false). Secrets
	// inside a stripped part still hard-block; anything that cannot
	// be stripped is counted in WalkResult.UnstrippedMultimodal.
	StripMultimodal bool
	Session         *vault.Session
}

// redactableIDKeys are read-only fields where reversible redaction
// preserves protocol semantics (correlation ids), unlike model/role/tool
// name/signature where a token would corrupt the field and blocking is
// the honest failure.
var redactableIDKeys = map[string]bool{
	"id":           true,
	"tool_call_id": true,
	"tool_use_id":  true,
	"call_id":      true,
}

// Typed opaque JWT drop uses detector.IsJWT so short-signature,
// alg:none empty-signature, and empty-payload (e30) forms drop too.

var immutableProtocolKeys = map[string]bool{
	"model":             true,
	"role":              true,
	"type":              true,
	"media_type":        true,
	"mimeType":          true,
	"mime_type":         true,
	"mediaType":         true,
	"content_type":      true,
	"contentType":       true,
	"mime":              true,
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
	"tool_choice":       true,
	"author":            true,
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
		BlockContexts:      make(map[string]int),
		UnknownVocabPassed: make(map[string]int),
	}
	mutatedRoot := walkNode(root, "", false, false, nil, eng, opts, res)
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

func walkNode(node any, parentKey string, readOnly bool, insideUserData bool, payload *payloadCtx, eng *detector.Engine, opts Options, res *WalkResult) any {
	switch v := node.(type) {
	case string:
		// If this is a JSON-encoded tool argument string (OpenAI tool_calls[].function.arguments),
		// parse and inspect/sanitize the inner JSON AST so escapes & key=value context are caught!
		if parentKey == "arguments" && looksLikeJSONObjectOrArray(v) {
			if inner, err := decodeStrictJSON([]byte(v)); err == nil {
				mutInner := walkNode(inner, "", readOnly, true, nil, eng, opts, res)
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
		return processString(v, parentKey, readOnly, payload, eng, opts, res)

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
			v[i] = walkNode(item, parentKey, readOnly, insideUserData, nil, eng, opts, res)
		}
		return v

	case map[string]any:
		detectMultimodal(v, res)
		if stripped, ok := tryStripMultimodalPart(v, parentKey, readOnly, eng, opts, res); ok {
			return stripped
		}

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
			parentKey == "functions" || parentKey == "tool_choice" ||
			parentKey == "function_call" || parentKey == "author" ||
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

			// Protocol fields fail closed wherever they nest —
			// metadata, input, arguments, functions, tool_choice,
			// author included. Core protocol keys (model/role/type/
			// tool_choice/author/...) are read-only even inside
			// user-data containers: redacting them would corrupt the
			// field, forwarding raw leaks, so findings block.
			// Opaque keys (signature/encrypted_content) and name/id
			// are read-only in protocol context (typed envelope,
			// protocol container, or outside user data) but remain
			// redactable user data inside tool input/arguments
			// objects with no protocol envelope.
			switch {
			case k == "signature" || k == "encrypted_content":
				if !childUserData || blockType != "" {
					childReadOnly = true
				}
			case immutableProtocolKeys[k]:
				childReadOnly = true
			case k == "name" || k == "id":
				if !childUserData || isToolSchemaDef || isProtocolEnvelope(v) ||
					parentKey == "metadata" || parentKey == "author" ||
					parentKey == "tool_choice" || parentKey == "functions" {
					childReadOnly = true
				}
			}
			if isThinkingBlock && blockType == "redacted_thinking" && k == "data" {
				childReadOnly = true
			}

			// Drop-on-miss: provider opaque reasoning tokens can be JWT-shaped.
			// Never forward an unverified JWT in signature/encrypted_content;
			// dropping the field degrades continuity instead of 403ing history.
			if (k == "signature" || k == "encrypted_content") && (blockType == "thinking" || blockType == "redacted_thinking" || blockType == "reasoning") {
				if str, ok := val.(string); ok && detector.IsJWT(str) {
					delete(v, k)
					res.Mutated = true
					res.RedactedCount++
					res.RedactedRules["opaque_jwt_dropped"]++
					res.RedactedCategories["secret"]++
					continue
				}
			}
			if stripMultimodalValueKey(v, k, childReadOnly, eng, opts, res) {
				continue
			}
			walked := walkNode(val, k, childReadOnly, childUserData, payloadForChild(parentKey, v, k), eng, opts, res)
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

		if opts.StripMultimodal && hasUnstrippedMultimodalMarker(v) {
			res.UnstrippedMultimodal++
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
//  0. secret_jwt with a vault session -> reversible redaction (JWT policy:
//     provider reasoning/history tokens are JWT-shaped; redacting them
//     keeps sessions working without forwarding the raw token. In
//     read-only protocol fields, where redaction would corrupt the field,
//     processString fails closed instead; typed thinking signatures and
//     reasoning encrypted_content are dropped before scanning. Every
//     other secret hard-blocks. Without a session/redact set — block_only
//     and local_only secret checks — JWTs hard-block like other secrets.)
//  1. BlockSet category -> block (secrets hard-block in every form).
//  2. Shadow finding in DivertSet -> divert signal (no block, no redact).
//  3. Shadow finding in RedactSet -> whole-value redaction (no span exists).
//  4. Direct finding in RedactSet -> span redaction.
//  5. Otherwise -> ignore.
func classifyFinding(f detector.Finding, opts Options) findingAction {
	// JWTs in history are reversibly redacted, never forwarded raw.
	// This unblocks provider reasoning tokens embedded in text while
	// keeping every other secret category hard-blocked.
	if f.RuleID == "secret_jwt" && opts.Session != nil && len(opts.RedactSet) > 0 {
		if f.FromShadow {
			return actionShadowRedact
		}
		return actionRedact
	}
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

func processString(s string, parentKey string, readOnly bool, payload *payloadCtx, eng *detector.Engine, opts Options, res *WalkResult) string {
	if s == "" {
		return s
	}
	// Whole-value data URI in any field (including a payload field
	// whose data is itself a data URI): header mime scan-and-pass,
	// header parameter scrub, then textual decode-scan-redact or
	// binary printable-scan block/divert on the comma payload.
	if trimmed := strings.TrimSpace(s); strings.HasPrefix(strings.ToLower(trimmed), "data:") {
		return processDataURI(trimmed, parentKey, readOnly, eng, opts, res)
	}
	// Inline/source payload data (inlineData.data, source.data):
	// textual payloads decode-scan-redact, binary payloads
	// printable-scan block/divert, keyed by sibling mime.
	if payload != nil {
		return processPayloadData(s, parentKey, readOnly, payload, eng, opts, res)
	}
	// Mime/type/model protocol vocabulary: scan-and-pass inversion.
	// Known vocabulary passes; unknown clean vocabulary passes and
	// counts as unknown in audit; a name/entity/email/date/secret
	// finding blocks. Local-only secret scans keep the plain path.
	if allowlistEnforced(opts) {
		switch {
		case isMimeKey(parentKey):
			return processVocabValue(s, parentKey, "mime", eng, opts, res)
		case parentKey == "type":
			return processVocabValue(s, parentKey, "type", eng, opts, res)
		case parentKey == "model":
			return processVocabValue(s, parentKey, "model", eng, opts, res)
		}
	}
	// Embedded data URI in prose: process each token, then plain-scan
	// the result for surrounding sensitive content.
	if strings.Contains(strings.ToLower(s), "data:") {
		if out, handled := processEmbeddedDataURIs(s, parentKey, readOnly, eng, opts, res); handled {
			if len(res.BlockFindings) > 0 || divertTotal(res) > 0 {
				return s
			}
			return processPlainString(out, parentKey, readOnly, eng, opts, res)
		}
	}
	return processPlainString(s, parentKey, readOnly, eng, opts, res)
}

// processEmbeddedDataURIs replaces data: URI tokens embedded in prose
// with their processed form. Token boundaries are whitespace/quotes/
// angle brackets; trailing sentence punctuation is preserved.
func processEmbeddedDataURIs(s, parentKey string, readOnly bool, eng *detector.Engine, opts Options, res *WalkResult) (string, bool) {
	lower := strings.ToLower(s)
	var b strings.Builder
	pos := 0
	handled := false
	for {
		i := strings.Index(lower[pos:], "data:")
		if i < 0 {
			break
		}
		i += pos
		// Must look like a data URI header: data:[mime][;params],
		comma := strings.Index(s[i:], ",")
		if comma < 0 || comma > 256 {
			pos = i + len("data:")
			continue
		}
		end := i
		for end < len(s) {
			c := s[end]
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
				c == '"' || c == '\'' || c == '<' || c == '>' {
				break
			}
			end++
		}
		token := s[i:end]
		trailing := ""
		for len(token) > 0 {
			c := token[len(token)-1]
			if c == '.' || c == ';' || c == ')' || c == ']' || c == '}' {
				// Keep base64 padding and payload braces: only trim
				// when the token has a comma payload already.
				if strings.Contains(token, ",") && c != '}' {
					trailing = string(c) + trailing
					token = token[:len(token)-1]
					continue
				}
			}
			break
		}
		b.WriteString(s[pos:i])
		b.WriteString(processDataURI(token, parentKey, readOnly, eng, opts, res))
		b.WriteString(trailing)
		pos = end
		handled = true
		if len(res.BlockFindings) > 0 || divertTotal(res) > 0 {
			return s, true
		}
	}
	if !handled {
		return s, false
	}
	b.WriteString(s[pos:])
	return b.String(), true
}

func processPlainString(s string, parentKey string, readOnly bool, eng *detector.Engine, opts Options, res *WalkResult) string {
	if s == "" {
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
	if parentKey == "model" {
		origFindings = filterVocabFindings(s, origFindings)
	}
	origFindings = filterMacBrakeKey(parentKey, origFindings)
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
			noteBlockContext(res, parentKey)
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

	// If the string cannot be redacted (read-only protocol field, no
	// session, or no redact set), ANY redact-category finding in it fails
	// closed — direct spans included. Read-only fields (model, role, tool
	// name/id, signature, encrypted_content, redacted_thinking.data,
	// cache_control.type, ...) are client-controlled strings, not opaque
	// payloads: forwarding a name/SSN/JWT raw because the field name is
	// trusted was the H1/H2 bypass. Redacting in place would corrupt the
	// protocol field (unknown model/role/tool), so block; legitimate
	// values produce no finding and pass through untouched. A previously
	// vaulted value reappearing here also blocks (ReplaceKnown check).
	// Exception: id-like fields redact in place instead of blocking.
	// Vault tokens are deterministic per session, so a UUID tool-call id
	// and its matching tool_result id map to the same token and pairing
	// survives; rehydration restores the original on response.
	redactableID := readOnly && redactableIDKeys[parentKey] &&
		opts.Session != nil && len(opts.RedactSet) > 0
	if (readOnly && !redactableID) || opts.Session == nil || len(opts.RedactSet) == 0 {
		blocked := false
		for _, f := range origRedact {
			res.BlockFindings = append(res.BlockFindings, f)
			noteBlockContext(res, parentKey)
			blocked = true
		}
		if shadowRedact {
			res.BlockFindings = append(res.BlockFindings, detector.Finding{RuleID: shadowRule, Category: shadowCat, Value: s})
			noteBlockContext(res, parentKey)
			blocked = true
		} else if ctxRedactCat != "" {
			res.BlockFindings = append(res.BlockFindings, detector.Finding{RuleID: ctxRedactRule, Category: ctxRedactCat, Value: s})
			noteBlockContext(res, parentKey)
			blocked = true
		}
		if !blocked && opts.Session != nil && opts.Session.ReplaceKnown(s) != s {
			res.BlockFindings = append(res.BlockFindings, detector.Finding{RuleID: "vaulted_value_in_readonly", Category: detector.CatIdentity, Value: s})
			noteBlockContext(res, parentKey)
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
			noteBlockContext(res, "__key__")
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

// auditContextKeys are parent keys safe to record verbatim in the audit
// log: fixed protocol/schema vocabulary, never client-chosen identifiers.
var auditContextKeys = func() map[string]bool {
	m := map[string]bool{"__key__": true, "__other__": true, "": true}
	for k := range immutableProtocolKeys {
		m[k] = true
	}
	for _, k := range []string{
		"name", "id", "content", "text", "thinking", "data", "input", "args",
		"arguments", "response", "metadata", "messages", "tools", "tool_calls",
		"function", "functionCall", "functionResponse", "functionDeclarations",
		"system", "prompt", "summary", "reasoning_content", "output", "result",
		"description", "title", "value", "key", "url", "path", "source",
		"media_type", "mimeType", "image_url", "file_url", "audio_url",
		"inlineData", "inline_data", "fileData", "file_data",
		"mime_type", "mediaType", "content_type", "contentType", "mime",
	} {
		m[k] = true
	}
	return m
}()

const maxBlockContexts = 32

// noteBlockContext records a block finding's parent key for audit counts
// without ever persisting a client-controlled key: allowlisted protocol
// keys verbatim, anything else as a truncated SHA-256 plus byte length
// (correlatable across events, zero content leak, bounded length). The
// number of distinct contexts per request is capped; overflow buckets
// into __other__ so audit records stay bounded.
func noteBlockContext(res *WalkResult, parentKey string) {
	if res.BlockContexts == nil {
		res.BlockContexts = make(map[string]int)
	}
	key := parentKey
	if !auditContextKeys[key] {
		sum := sha256.Sum256([]byte(parentKey))
		key = "key_sha256_" + hex.EncodeToString(sum[:6]) + "_len" + fmt.Sprint(len(parentKey))
	}
	if _, ok := res.BlockContexts[key]; !ok && len(res.BlockContexts) >= maxBlockContexts {
		key = "__other__"
	}
	res.BlockContexts[key]++
}

var allowedMimeTypes = map[string]bool{
	"image": true, "application": true, "audio": true, "video": true,
	"text": true, "font": true, "multipart": true, "message": true,
	"model": true,
}

var allowedMimeSubtypes = func() map[string]bool {
	m := map[string]bool{}
	for _, t := range strings.Fields("png jpeg jpg gif webp svg+xml tiff bmp x-icon vnd.microsoft.icon heic heif heics heifs avif jxl x-jxl jp2 jpx jpm mj2 x-tga qoi x-qoi vnd.adobe.photoshop xcf vnd.gimp.xcf x-xpixmap x-portable-pixmap x-portable-graymap x-portable-bitmap x-portable-anymap pdf octet-stream json xml plain html csv markdown rtf zip gzip x-tar x-7z-compressed x-bzip2 x-xz x-zstd zstd x-lz4 x-snappy-framed msword vnd.openxmlformats-officedocument.wordprocessingml.document vnd.openxmlformats-officedocument.spreadsheetml.sheet vnd.openxmlformats-officedocument.presentationml.presentation vnd.ms-excel vnd.ms-powerpoint vnd.oasis.opendocument.text vnd.oasis.opendocument.spreadsheet vnd.oasis.opendocument.presentation epub+zip x-mobipocket-ebook postscript x-eps x-tex x-latex x-bibtex dicom fhir+json fhir+xml hl7-v2+er7 mp3 wav x-wav wave vnd.wave ogg opus flac x-flac aac x-aac m4a x-m4a mp4a-latm aiff x-aiff basic midi x-midi amr amr-wb vorbis spx x-speex weba webm mp4 mov avi mkv mpeg quicktime x-m4v 3gpp 3gpp2 mp2t x-flv x-ms-wmv x-ms-asf x-msvideo x-matroska x-mpegurl vnd.apple.mpegurl dash+xml woff woff2 ttf otf sfnt collection vnd.ms-fontobject font-woff font-woff2 x-font-ttf x-font-otf form-data mixed alternative related digest parallel report signed encrypted rfc822 global delivery-status disposition-notification gltf-binary gltf+json stl obj x-ndjson ndjson vnd.api+json ld+json hal+json problem+json problem+xml atom+xml rss+xml xhtml+xml mathml+xml geo+json x-yaml yaml x-python x-java-source x-c x-c++ x-sh x-shellscript javascript ecmascript typescript x-typescript css wasm x-wasm protobuf x-protobuf grpc grpc+proto msgpack x-msgpack cbor bson parquet vnd.apache.parquet avro x-avro vnd.apache.arrow.file vnd.apache.arrow.stream sqlite x-sqlite3 vnd.sqlite3 x-iso9660-image x-apple-diskimage x-debian-package x-rpm calendar vcard x-vcard directory x-www-form-urlencoded pkcs7-mime pkcs7-signature pgp-encrypted pgp-signature x-pkcs12 pkcs8 x-x509-ca-cert x-pem-file tab-separated-values x-tsv x-markdown") {
		m[t] = true
	}
	return m
}()

// SanitizeMimeKind keeps a client-supplied mime type audit-safe via
// strict type/subtype allowlists: application/x-<slug> collapses to
// application/other, unknown types to <redacted>, parameters dropped.
// Exported so the proxy audit sanitizer shares the same allowlist.
func SanitizeMimeKind(mt string) string {
	l := strings.ToLower(strings.TrimSpace(mt))
	if i := strings.Index(l, ";"); i >= 0 {
		l = strings.TrimSpace(l[:i])
	}
	typ, subtype, ok := strings.Cut(l, "/")
	if !ok || !allowedMimeTypes[typ] {
		return "<redacted>"
	}
	if !allowedMimeSubtypes[subtype] && !knownMimeSubtypesExtra[subtype] {
		return typ + "/other"
	}
	return typ + "/" + subtype
}

func sanitizeMimeKind(mt string) string { return SanitizeMimeKind(mt) }

// allowlistEnforced reports whether scan-and-pass vocabulary and
// payload handling apply: sanitizing (cloud) options only. The
// local_only secret scan (BlockSet only, no redact set) must not
// block local multimodal or domain type values that never leave the
// machine; binary/textual payloads are still secret-scanned there.
func allowlistEnforced(opts Options) bool {
	return len(opts.RedactSet) > 0 || opts.BlockSet[detector.CatIdentity] ||
		opts.BlockSet["person"]
}

func isMimeKey(k string) bool {
	switch k {
	case "media_type", "mimeType", "mime_type", "mediaType",
		"content_type", "contentType", "mime":
		return true
	}
	return false
}

// bareContentKinds are non-mime content_type values some APIs use.
var bareContentKinds = map[string]bool{
	"text": true, "image": true, "audio": true, "video": true,
	"document": true, "file": true, "json": true, "xml": true,
	"html": true, "markdown": true, "csv": true, "pdf": true,
	"base64": true, "url": true,
}

// payloadForChild reports whether map child k is an inline/source
// payload string (inlineData.data, source.data, input_audio.data,
// b64_json, ...) and, if so, its sibling mime + encoding. A generic
// tool-input {"data": "..."} with no mime/format sibling is ordinary
// user data and returns nil.
func payloadForChild(parentKey string, m map[string]any, k string) *payloadCtx {
	switch k {
	case "b64_json", "base64_data", "image_data", "audio_data", "file_data":
		return &payloadCtx{mime: "application/octet-stream", encoding: "base64", explicitBase64: true}
	}
	if k != "data" {
		return nil
	}
	mime := ""
	for _, mk := range []string{"mimeType", "mime_type", "media_type", "mediaType", "content_type", "contentType", "mime"} {
		if v, ok := m[mk].(string); ok && strings.TrimSpace(v) != "" {
			mime = strings.ToLower(strings.TrimSpace(strings.SplitN(v, ";", 2)[0]))
			break
		}
	}
	typ, _ := m["type"].(string)
	typ = strings.ToLower(strings.TrimSpace(typ))
	format, _ := m["format"].(string)
	format = strings.ToLower(strings.TrimSpace(format))
	switch {
	case mime != "":
		enc := ""
		switch {
		case typ == "base64" || parentKey == "inlineData" || parentKey == "inline_data":
			enc = "base64"
		case typ == "text" || typ == "plain":
			enc = "plain"
		case isBinaryMime(mime):
			enc = "base64"
		}
		return &payloadCtx{mime: mime, encoding: enc, explicitBase64: typ == "base64"}
	case parentKey == "inlineData" || parentKey == "inline_data":
		return &payloadCtx{mime: "application/octet-stream", encoding: "base64"}
	case parentKey == "source" && (typ == "base64" || typ == "text"):
		if typ == "text" {
			return &payloadCtx{mime: "text/plain", encoding: "plain"}
		}
		return &payloadCtx{mime: "application/octet-stream", encoding: "base64", explicitBase64: true}
	case format != "":
		return &payloadCtx{mime: "audio/" + format, encoding: "base64"}
	case parentKey == "input_audio" || typ == "input_audio":
		return &payloadCtx{mime: "audio/wav", encoding: "base64"}
	}
	return nil
}

// scrubDataURIParams redacts (or, in read-only/no-session contexts,
// blocks on) sensitive values in data-URI header parameters:
// data:image/png;name=Jane Public;base64,... and percent-encoded or
// email parameter values never forward raw. The payload after the
// first comma is untouched (already block-scanned by the caller).
func scrubDataURIParams(s, parentKey string, readOnly bool, eng *detector.Engine, opts Options, res *WalkResult) string {
	comma := strings.Index(s, ",")
	if comma < 0 {
		return s
	}
	header, rest := s[:comma], s[comma:]
	if !strings.Contains(header, ";") {
		return s
	}
	if res.DivertCategories == nil {
		res.DivertCategories = make(map[string]int)
	}
	if res.ShadowCategories == nil {
		res.ShadowCategories = make(map[string]int)
	}
	// Block-category scan over the whole header first.
	for _, f := range eng.Scan(header) {
		if classifyFinding(f, opts) == actionBlock {
			res.BlockFindings = append(res.BlockFindings, f)
			noteBlockContext(res, parentKey)
		}
	}
	if len(res.BlockFindings) > 0 {
		return s
	}
	canRedact := !readOnly && opts.Session != nil && len(opts.RedactSet) > 0
	segs := strings.Split(header, ";")
	changed := false
	for i := 1; i < len(segs); i++ {
		seg := segs[i]
		if seg == "" || seg == "base64" {
			continue
		}
		key, val, hasEq := strings.Cut(seg, "=")
		target := seg
		if hasEq {
			target = val
		}
		var redactCat, redactRule string
		divert := false
		for _, f := range eng.Scan(target) {
			switch classifyFinding(f, opts) {
			case actionBlock:
				res.BlockFindings = append(res.BlockFindings, f)
				noteBlockContext(res, parentKey)
			case actionDivert:
				res.DivertCategories[f.Category]++
				divert = true
			case actionShadowRedact, actionRedact:
				if redactCat == "" {
					redactCat, redactRule = f.Category, f.RuleID
				}
			}
		}
		// Parameter name itself can carry PII (jane_public=x).
		if hasEq {
			for _, f := range eng.Scan(key) {
				switch classifyFinding(f, opts) {
				case actionBlock:
					res.BlockFindings = append(res.BlockFindings, f)
					noteBlockContext(res, parentKey)
				case actionDivert:
					res.DivertCategories[f.Category]++
					divert = true
				case actionRedact, actionShadowRedact:
					// Sensitive key tokenizes the whole segment even
					// when the value is also sensitive; otherwise the
					// key forwards raw beside the value token.
					redactCat, redactRule = f.Category, f.RuleID
					target = seg
					hasEq = false
				}
			}
		}
		if len(res.BlockFindings) > 0 {
			return s
		}
		if divert {
			return s // caller routes original to local backend
		}
		if redactCat == "" {
			continue
		}
		if !canRedact {
			res.BlockFindings = append(res.BlockFindings,
				detector.Finding{RuleID: redactRule, Category: redactCat, Value: target})
			noteBlockContext(res, parentKey)
			return s
		}
		tok := opts.Session.GetOrCreate(redactCat, target)
		if hasEq {
			segs[i] = key + "=" + tok
		} else {
			segs[i] = tok
		}
		res.RedactedCount++
		res.RedactedRules[redactRule]++
		res.RedactedCategories[redactCat]++
		res.Mutated = true
		changed = true
	}
	if !changed {
		return s
	}
	return strings.Join(segs, ";") + rest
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
		res.MultimodalKinds = appendUnique(res.MultimodalKinds, "mimeType:"+sanitizeMimeKind(mt))
	}
	if mt, ok := m["media_type"].(string); ok && !strings.HasPrefix(strings.ToLower(mt), "text/") {
		res.HasMultimodal = true
		res.MultimodalKinds = appendUnique(res.MultimodalKinds, "media_type:"+sanitizeMimeKind(mt))
	}
	if mt, ok := m["mime_type"].(string); ok && !strings.HasPrefix(strings.ToLower(mt), "text/") {
		res.HasMultimodal = true
		res.MultimodalKinds = appendUnique(res.MultimodalKinds, "mime_type:"+sanitizeMimeKind(mt))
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
