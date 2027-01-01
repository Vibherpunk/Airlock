package stream

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/Vibherpunk/airlock/internal/schema"
	"github.com/Vibherpunk/airlock/internal/vault"
)

const maxSSELineBytes = 16 * 1024 * 1024 // 16 MiB per SSE line safety cap

// ErrTruncatedStream marks an SSE stream that ended (clean EOF or read
// error) before any terminal event: no [DONE], finish_reason, message_stop,
// or response.completed. The client must treat the answer as incomplete.
var ErrTruncatedStream = errors.New("upstream SSE stream truncated before terminal event")

// terminalMarkers are substrings that prove a stream reached its end.
var terminalMarkers = []string{
	"data: [DONE]",
	"data:[DONE]",
	`"finish_reason":"`,
	`"finish_reason": "`,
	`"type":"message_stop"`,
	`"type": "message_stop"`,
	`"type":"response.completed"`,
	`"type": "response.completed"`,
	`"type":"response.incomplete"`,
	`"type": "response.incomplete"`,
	`"finishReason":"`,
	`"finishReason": "`,
	`"type":"response.failed"`,
	`"type": "response.failed"`,
	`"type":"error"`,
	`"type": "error"`,
	`"error":{`,
	`"error": {`,
	`"blockReason":"`,
	`"blockReason": "`,
}

func hasTerminalMarker(s string) bool {
	for _, m := range terminalMarkers {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

// SlidingRehydrator re-hydrates AIRLOCK_* placeholders across arbitrarily split streaming
// text chunks without breaking tokens split across BPE/SSE boundaries.
type SlidingRehydrator struct {
	sess         *vault.Session
	buf          string
	maxLen       int
	jsonFragment bool // true for inner JSON string deltas (arguments / partial_json)
}

// NewSlidingRehydrator creates a per-stream token re-hydrator.
func NewSlidingRehydrator(sess *vault.Session, jsonFragment bool) *SlidingRehydrator {
	maxLen := 32
	if sess != nil {
		if m := sess.MaxTokenLen(); m > maxLen {
			maxLen = m
		}
	}
	return &SlidingRehydrator{
		sess:         sess,
		maxLen:       maxLen,
		jsonFragment: jsonFragment,
	}
}

func (r *SlidingRehydrator) replace(s string) string {
	if r.sess == nil {
		return s
	}
	if r.jsonFragment {
		return r.sess.RehydrateJSONFragment(s)
	}
	return r.sess.Rehydrate(s)
}

// Push accepts the next text delta and returns the safe prefix ready to emit immediately.
// Any trailing bytes that could be an incomplete AIRLOCK_* token (or a strict prefix of a
// longer vaulted token like AIRLOCK_ENT_100 vs AIRLOCK_ENT_1000) are held in buf.
func (r *SlidingRehydrator) Push(chunk string) string {
	if r.sess == nil || !r.sess.HasTokens() {
		return chunk
	}
	r.buf += chunk

	// Split off any potentially incomplete trailing token BEFORE calling replace so we never
	// prematurely replace AIRLOCK_ENT_100 when AIRLOCK_ENT_1000 is still arriving.
	hold := trailingHoldLen(r.buf, r.maxLen, r.sess)
	safePart := r.buf[:len(r.buf)-hold]
	tailPart := r.buf[len(r.buf)-hold:]

	if safePart != "" {
		safePart = r.replace(safePart)
	}
	r.buf = tailPart
	return safePart
}

// Flush drains any remaining buffered text at stream or block termination.
func (r *SlidingRehydrator) Flush() string {
	if r.buf == "" {
		return ""
	}
	out := r.replace(r.buf)
	r.buf = ""
	return out
}

func trailingHoldLen(s string, maxLen int, sess *vault.Session) int {
	if s == "" {
		return 0
	}
	searchStart := len(s) - maxLen
	if searchStart < 0 {
		searchStart = 0
	}
	if idx := strings.LastIndex(s[searchStart:], vault.TokenPrefix); idx >= 0 {
		absIdx := searchStart + idx
		tail := s[absIdx:]
		if len(tail) <= maxLen && allTokenChars(tail) {
			// Hold if incomplete (doesn't end in complete token) OR if a strictly longer vaulted token starts with tail.
			if sess != nil && sess.HasLongerPrefix(tail) {
				return len(tail)
			}
			// If tail itself is NOT already a complete vaulted token, hold it while <= maxLen.
			if sess != nil && sess.Rehydrate(tail) == tail && len(tail) < maxLen {
				return len(tail)
			}
		}
	}

	best := 0
	prefix := vault.TokenPrefix
	maxCheck := len(prefix) - 1
	if len(s) < maxCheck {
		maxCheck = len(s)
	}
	for n := maxCheck; n >= 1; n-- {
		if strings.HasSuffix(s, prefix[:n]) {
			best = n
			break
		}
	}
	if sess != nil {
		if h := sess.LongestTokenSuffixHold(s[searchStart:]); h > best {
			best = h
		}
	}
	return best
}

func allTokenChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

type sseEvent struct {
	rawLines  []string // non-data lines (event:, id:, retry:, comments)
	dataLines []string
}

type sseState struct {
	sess              *vault.Session
	channels          map[string]*SlidingRehydrator
	lastOpenAIID      string
	lastOpenAICreated any
	lastOpenAIModel   string
	sawOpenAIFinish   bool
}

func (st *sseState) get(key string, jsonFrag bool) *SlidingRehydrator {
	r, ok := st.channels[key]
	if !ok {
		r = NewSlidingRehydrator(st.sess, jsonFrag)
		st.channels[key] = r
	}
	return r
}

// RehydrateSSE streams Server-Sent Events from src to dst by buffering complete SSE event
// blocks (between blank lines), parsing multi-line JSON `data:` payloads, re-hydrating all
// OpenAI Chat/Tool/Responses, Anthropic Text/Tool, and Gemini Text/FunctionCall channels via
// SlidingRehydrators, and flushing buffered deltas BEFORE terminal/stop events without breaking
// SSE event framing or JSON escaping.
func RehydrateSSE(dst io.Writer, src io.Reader, sess *vault.Session, flushFn func()) error {
	return RehydrateSSEChecked(dst, src, sess, flushFn, false)
}

// RehydrateSSEChecked is RehydrateSSE with optional terminal-event
// validation: when expectTerminal is true and the stream carries data
// events but ends without a terminal marker, it returns ErrTruncatedStream
// so the caller aborts instead of presenting a partial answer as complete.
func RehydrateSSEChecked(dst io.Writer, src io.Reader, sess *vault.Session, flushFn func(), expectTerminal bool) error {
	// Fast pass-through when session has no reversible tokens.
	if sess == nil || !sess.HasTokens() {
		buf := make([]byte, 32*1024)
		sawTerminal := false
		var tail string
		for {
			n, rerr := src.Read(buf)
			if n > 0 {
				chunk := string(buf[:n])
				joined := tail + chunk
				if hasTerminalMarker(joined) {
					sawTerminal = true
				}
				if len(joined) > 64 {
					tail = joined[len(joined)-64:]
				} else {
					tail = joined
				}
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return werr
				}
				if flushFn != nil {
					flushFn()
				}
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					if expectTerminal && !sawTerminal {
						return ErrTruncatedStream
					}
					return nil
				}
				if expectTerminal && !sawTerminal {
					return fmt.Errorf("%w: %w", ErrTruncatedStream, rerr)
				}
				return rerr
			}
		}
	}

	br := bufio.NewReaderSize(src, 64*1024)
	st := &sseState{
		sess:     sess,
		channels: make(map[string]*SlidingRehydrator),
	}

	writeBlock := func(headerLines []string, dataPayload string) error {
		var b strings.Builder
		for _, h := range headerLines {
			b.WriteString(h)
			b.WriteByte('\n')
		}
		if dataPayload != "" {
			for _, dl := range strings.Split(dataPayload, "\n") {
				b.WriteString("data: ")
				b.WriteString(dl)
				b.WriteByte('\n')
			}
		}
		b.WriteByte('\n')
		if _, err := io.WriteString(dst, b.String()); err != nil {
			return err
		}
		if flushFn != nil {
			flushFn()
		}
		return nil
	}

	flushOpenAIChoice := func(choiceIdx int) error {
		// Flush content delta for this choice.
		ckey := fmt.Sprintf("openai:content:%d", choiceIdx)
		if r, ok := st.channels[ckey]; ok {
			if rem := r.Flush(); rem != "" {
				evt := map[string]any{
					"id":      fallbackStr(st.lastOpenAIID, "chatcmpl-airlock"),
					"object":  "chat.completion.chunk",
					"created": fallbackAny(st.lastOpenAICreated, 0),
					"model":   st.lastOpenAIModel,
					"choices": []any{
						map[string]any{
							"index": choiceIdx,
							"delta": map[string]any{"content": rem},
						},
					},
				}
				b, _ := marshalCompact(evt)
				if err := writeBlock(nil, string(b)); err != nil {
					return err
				}
			}
		}
		for _, rk := range []string{"reasoning_content", "reasoning"} {
			rkey := fmt.Sprintf("openai:reasoning:%d:%s", choiceIdx, rk)
			if r, ok := st.channels[rkey]; ok {
				if rem := r.Flush(); rem != "" {
					evt := map[string]any{
						"id":      fallbackStr(st.lastOpenAIID, "chatcmpl-airlock"),
						"object":  "chat.completion.chunk",
						"created": fallbackAny(st.lastOpenAICreated, 0),
						"model":   st.lastOpenAIModel,
						"choices": []any{
							map[string]any{
								"index": choiceIdx,
								"delta": map[string]any{rk: rem},
							},
						},
					}
					b, _ := marshalCompact(evt)
					if err := writeBlock(nil, string(b)); err != nil {
						return err
					}
				}
			}
		}
		// Flush all tool call argument deltas for this choice in deterministic order.
		prefix := fmt.Sprintf("openai:tool:%d:", choiceIdx)
		var toolKeys []string
		for k := range st.channels {
			if strings.HasPrefix(k, prefix) {
				toolKeys = append(toolKeys, k)
			}
		}
		sort.Strings(toolKeys)
		for _, tk := range toolKeys {
			if rem := st.channels[tk].Flush(); rem != "" {
				tcIdx, _ := strconv.Atoi(strings.TrimPrefix(tk, prefix))
				evt := map[string]any{
					"id":      fallbackStr(st.lastOpenAIID, "chatcmpl-airlock"),
					"object":  "chat.completion.chunk",
					"created": fallbackAny(st.lastOpenAICreated, 0),
					"model":   st.lastOpenAIModel,
					"choices": []any{
						map[string]any{
							"index": choiceIdx,
							"delta": map[string]any{
								"tool_calls": []any{
									map[string]any{
										"index": tcIdx,
										"function": map[string]any{
											"arguments": rem,
										},
									},
								},
							},
						},
					},
				}
				b, _ := marshalCompact(evt)
				if err := writeBlock(nil, string(b)); err != nil {
					return err
				}
			}
		}
		return nil
	}

	flushAllOpenAI := func() error {
		choiceSet := map[int]bool{}
		for k := range st.channels {
			if strings.HasPrefix(k, "openai:content:") {
				idx, _ := strconv.Atoi(strings.TrimPrefix(k, "openai:content:"))
				choiceSet[idx] = true
			} else if strings.HasPrefix(k, "openai:reasoning:") {
				rest := strings.TrimPrefix(k, "openai:reasoning:")
				if cStr, _, ok := strings.Cut(rest, ":"); ok {
					idx, _ := strconv.Atoi(cStr)
					choiceSet[idx] = true
				}
			} else if strings.HasPrefix(k, "openai:tool:") {
				rest := strings.TrimPrefix(k, "openai:tool:")
				if cStr, _, ok := strings.Cut(rest, ":"); ok {
					idx, _ := strconv.Atoi(cStr)
					choiceSet[idx] = true
				}
			}
		}
		var indices []int
		for idx := range choiceSet {
			indices = append(indices, idx)
		}
		sort.Ints(indices)
		for _, idx := range indices {
			if err := flushOpenAIChoice(idx); err != nil {
				return err
			}
		}
		return nil
	}

	flushAnthropicBlock := func(blockIdx int) error {
		tkey := fmt.Sprintf("anthropic:text:%d", blockIdx)
		if r, ok := st.channels[tkey]; ok {
			if rem := r.Flush(); rem != "" {
				evt := map[string]any{
					"type":  "content_block_delta",
					"index": blockIdx,
					"delta": map[string]any{"type": "text_delta", "text": rem},
				}
				b, _ := marshalCompact(evt)
				if err := writeBlock([]string{"event: content_block_delta"}, string(b)); err != nil {
					return err
				}
			}
		}
		thkey := fmt.Sprintf("anthropic:thinking:%d", blockIdx)
		if r, ok := st.channels[thkey]; ok {
			if rem := r.Flush(); rem != "" {
				evt := map[string]any{
					"type":  "content_block_delta",
					"index": blockIdx,
					"delta": map[string]any{"type": "thinking_delta", "thinking": rem},
				}
				b, _ := marshalCompact(evt)
				if err := writeBlock([]string{"event: content_block_delta"}, string(b)); err != nil {
					return err
				}
			}
		}
		jkey := fmt.Sprintf("anthropic:tool:%d", blockIdx)
		if r, ok := st.channels[jkey]; ok {
			if rem := r.Flush(); rem != "" {
				evt := map[string]any{
					"type":  "content_block_delta",
					"index": blockIdx,
					"delta": map[string]any{"type": "input_json_delta", "partial_json": rem},
				}
				b, _ := marshalCompact(evt)
				if err := writeBlock([]string{"event: content_block_delta"}, string(b)); err != nil {
					return err
				}
			}
		}
		return nil
	}

	flushAllAnthropic := func() error {
		seen := map[int]bool{}
		for k := range st.channels {
			if strings.HasPrefix(k, "anthropic:text:") {
				idx, _ := strconv.Atoi(strings.TrimPrefix(k, "anthropic:text:"))
				seen[idx] = true
			} else if strings.HasPrefix(k, "anthropic:thinking:") {
				idx, _ := strconv.Atoi(strings.TrimPrefix(k, "anthropic:thinking:"))
				seen[idx] = true
			} else if strings.HasPrefix(k, "anthropic:tool:") {
				idx, _ := strconv.Atoi(strings.TrimPrefix(k, "anthropic:tool:"))
				seen[idx] = true
			}
		}
		var idxs []int
		for idx := range seen {
			idxs = append(idxs, idx)
		}
		sort.Ints(idxs)
		for _, idx := range idxs {
			if err := flushAnthropicBlock(idx); err != nil {
				return err
			}
		}
		return nil
	}

	flushResponses := func() error {
		if r, ok := st.channels["openai:responses:text"]; ok {
			if rem := r.Flush(); rem != "" {
				evt := map[string]any{"type": "response.output_text.delta", "delta": rem}
				b, _ := marshalCompact(evt)
				if err := writeBlock([]string{"event: response.output_text.delta"}, string(b)); err != nil {
					return err
				}
			}
		}
		for _, rt := range []string{"response.reasoning_summary_text.delta", "response.reasoning_text.delta"} {
			if r, ok := st.channels["openai:responses:reasoning:"+rt]; ok {
				if rem := r.Flush(); rem != "" {
					evt := map[string]any{"type": rt, "delta": rem}
					b, _ := marshalCompact(evt)
					if err := writeBlock([]string{"event: " + rt}, string(b)); err != nil {
						return err
					}
				}
			}
		}
		if r, ok := st.channels["openai:responses:args"]; ok {
			if rem := r.Flush(); rem != "" {
				evt := map[string]any{"type": "response.function_call_arguments.delta", "delta": rem}
				b, _ := marshalCompact(evt)
				if err := writeBlock([]string{"event: response.function_call_arguments.delta"}, string(b)); err != nil {
					return err
				}
			}
		}
		return nil
	}

	flushGemini := func() error {
		if r, ok := st.channels["gemini:thought"]; ok {
			if rem := r.Flush(); rem != "" {
				evt := map[string]any{
					"candidates": []any{
						map[string]any{
							"index": 0,
							"content": map[string]any{
								"role":  "model",
								"parts": []any{map[string]any{"text": rem, "thought": true}},
							},
						},
					},
				}
				b, _ := marshalCompact(evt)
				if err := writeBlock(nil, string(b)); err != nil {
					return err
				}
			}
		}
		if r, ok := st.channels["gemini:text"]; ok {
			if rem := r.Flush(); rem != "" {
				evt := map[string]any{
					"candidates": []any{
						map[string]any{
							"index": 0,
							"content": map[string]any{
								"role":  "model",
								"parts": []any{map[string]any{"text": rem}},
							},
						},
					},
				}
				b, _ := marshalCompact(evt)
				if err := writeBlock(nil, string(b)); err != nil {
					return err
				}
			}
		}
		return nil
	}

	sawTerminal := false
	processEvent := func(ev *sseEvent) error {
		if len(ev.dataLines) > 0 {
			joined := strings.Join(ev.dataLines, "\n")
			if joined == "[DONE]" || hasTerminalMarker(joined) {
				sawTerminal = true
			}
		}
		if len(ev.dataLines) == 0 {
			if len(ev.rawLines) > 0 {
				return writeBlock(ev.rawLines, "")
			}
			return nil
		}
		payload := strings.TrimSpace(strings.Join(ev.dataLines, "\n"))
		if payload == "[DONE]" {
			if err := flushAllOpenAI(); err != nil {
				return err
			}
			if err := flushResponses(); err != nil {
				return err
			}
			return writeBlock(ev.rawLines, "[DONE]")
		}

		dec := json.NewDecoder(strings.NewReader(payload))
		dec.UseNumber()
		var obj map[string]any
		if err := dec.Decode(&obj); err != nil {
			return writeBlock(ev.rawLines, payload)
		}

		// Record OpenAI chunk metadata.
		if id, ok := obj["id"].(string); ok && id != "" {
			st.lastOpenAIID = id
		}
		if c, ok := obj["created"]; ok && c != nil {
			st.lastOpenAICreated = c
		}
		if m, ok := obj["model"].(string); ok && m != "" {
			st.lastOpenAIModel = m
		}

		// Flush Anthropic block deltas BEFORE emitting content_block_stop / message_stop.
		if t, ok := obj["type"].(string); ok {
			switch t {
			case "content_block_stop":
				bIdx := intFromAny(obj["index"], 0)
				if err := flushAnthropicBlock(bIdx); err != nil {
					return err
				}
			case "message_stop":
				if err := flushAllAnthropic(); err != nil {
					return err
				}
			case "response.output_text.done", "response.function_call_arguments.done", "response.reasoning_summary_text.done", "response.reasoning_text.done", "response.content_part.done", "response.output_item.done", "response.completed", "response.incomplete":
				if err := flushResponses(); err != nil {
					return err
				}
			}
		}

		mutated := st.rehydrateEventObject(obj)

		// Flush buffered OpenAI deltas AFTER pushing this event's deltas, appending any
		// remaining tail into this event's delta (or emitting a flush chunk) before finish_reason.
		if choices, ok := obj["choices"].([]any); ok {
			for i, ch := range choices {
				cm, ok := ch.(map[string]any)
				if !ok {
					continue
				}
				if fr, hasFR := cm["finish_reason"]; hasFR && fr != nil {
					cIdx := intFromAny(cm["index"], i)
					ckey := fmt.Sprintf("openai:content:%d", cIdx)
					if r, exists := st.channels[ckey]; exists {
						if delta, ok := cm["delta"].(map[string]any); ok {
							if existing, ok := delta["content"].(string); ok && existing != "" {
								if rem := r.Flush(); rem != "" {
									delta["content"] = existing + rem
									mutated = true
								}
							}
						}
					}
					if err := flushOpenAIChoice(cIdx); err != nil {
						return err
					}
					st.sawOpenAIFinish = true
				}
			}
		}

		if !mutated {
			return writeBlock(ev.rawLines, payload)
		}
		outBytes, err := marshalCompact(obj)
		if err != nil {
			return writeBlock(ev.rawLines, payload)
		}
		return writeBlock(ev.rawLines, string(outBytes))
	}

	var cur sseEvent
	for {
		line, err := readLineBounded(br, maxSSELineBytes)
		if err != nil && !errors.Is(err, io.EOF) {
			if expectTerminal && !sawTerminal {
				return fmt.Errorf("%w: %w", ErrTruncatedStream, err)
			}
			return err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			if len(cur.rawLines) > 0 || len(cur.dataLines) > 0 {
				if perr := processEvent(&cur); perr != nil {
					return perr
				}
				cur = sseEvent{}
			}
		} else if strings.HasPrefix(trimmed, "data:") {
			d := strings.TrimPrefix(trimmed, "data:")
			if strings.HasPrefix(d, " ") {
				d = d[1:]
			}
			cur.dataLines = append(cur.dataLines, d)
		} else {
			cur.rawLines = append(cur.rawLines, trimmed)
		}

		if errors.Is(err, io.EOF) {
			if len(cur.rawLines) > 0 || len(cur.dataLines) > 0 {
				if perr := processEvent(&cur); perr != nil {
					return perr
				}
			}
			break
		}
	}

	// Final safety flushes on EOF across all provider channels.
	if err := flushAllOpenAI(); err != nil {
		return err
	}
	if err := flushAllAnthropic(); err != nil {
		return err
	}
	if err := flushResponses(); err != nil {
		return err
	}
	if err := flushGemini(); err != nil {
		return err
	}
	if expectTerminal && !sawTerminal {
		return ErrTruncatedStream
	}
	return nil
}

func (st *sseState) rehydrateEventObject(obj map[string]any) bool {
	mutated := false

	// 1. OpenAI Chat Completions chunks
	if choices, ok := obj["choices"].([]any); ok {
		for i, ch := range choices {
			cm, ok := ch.(map[string]any)
			if !ok {
				continue
			}
			cIdx := intFromAny(cm["index"], i)
			delta, ok := cm["delta"].(map[string]any)
			if !ok {
				continue
			}
			if txt, ok := delta["content"].(string); ok && txt != "" {
				out := st.get(fmt.Sprintf("openai:content:%d", cIdx), false).Push(txt)
				if out != txt {
					delta["content"] = out
					mutated = true
				}
			}
			for _, rk := range []string{"reasoning_content", "reasoning"} {
				if txt, ok := delta[rk].(string); ok && txt != "" {
					out := st.get(fmt.Sprintf("openai:reasoning:%d:%s", cIdx, rk), false).Push(txt)
					if out != txt {
						delta[rk] = out
						mutated = true
					}
				}
			}
			if tcs, ok := delta["tool_calls"].([]any); ok {
				for pos, tc := range tcs {
					tcm, ok := tc.(map[string]any)
					if !ok {
						continue
					}
					tcIdx := intFromAny(tcm["index"], pos)
					fn, ok := tcm["function"].(map[string]any)
					if !ok {
						continue
					}
					if args, ok := fn["arguments"].(string); ok && args != "" {
						key := fmt.Sprintf("openai:tool:%d:%d", cIdx, tcIdx)
						out := st.get(key, true).Push(args)
						if out != args {
							fn["arguments"] = out
							mutated = true
						}
					}
				}
			}
		}
	}

	// 2. Anthropic Messages streaming (thinking_delta rehydrates; signature_delta is opaque)
	if delta, ok := obj["delta"].(map[string]any); ok {
		bIdx := intFromAny(obj["index"], 0)
		dt, _ := delta["type"].(string)
		switch dt {
		case "text_delta":
			if txt, ok := delta["text"].(string); ok && txt != "" {
				out := st.get(fmt.Sprintf("anthropic:text:%d", bIdx), false).Push(txt)
				if out != txt {
					delta["text"] = out
					mutated = true
				}
			}
		case "thinking_delta":
			if txt, ok := delta["thinking"].(string); ok && txt != "" {
				out := st.get(fmt.Sprintf("anthropic:thinking:%d", bIdx), false).Push(txt)
				if out != txt {
					delta["thinking"] = out
					mutated = true
				}
			}
		case "input_json_delta":
			if pj, ok := delta["partial_json"].(string); ok && pj != "" {
				out := st.get(fmt.Sprintf("anthropic:tool:%d", bIdx), true).Push(pj)
				if out != pj {
					delta["partial_json"] = out
					mutated = true
				}
			}
		}
	}

	// 3. OpenAI Responses API deltas & terminal objects
	if t, _ := obj["type"].(string); strings.HasPrefix(t, "response.") {
		switch t {
		case "response.output_text.delta":
			if txt, ok := obj["delta"].(string); ok && txt != "" {
				out := st.get("openai:responses:text", false).Push(txt)
				if out != txt {
					obj["delta"] = out
					mutated = true
				}
			}
		case "response.reasoning_summary_text.delta", "response.reasoning_text.delta":
			if txt, ok := obj["delta"].(string); ok && txt != "" {
				out := st.get("openai:responses:reasoning:"+t, false).Push(txt)
				if out != txt {
					obj["delta"] = out
					mutated = true
				}
			}
		case "response.reasoning_summary_text.done", "response.reasoning_text.done":
			if txt, ok := obj["text"].(string); ok && st.sess != nil && st.sess.HasTokens() {
				if rehyd := st.sess.Rehydrate(txt); rehyd != txt {
					obj["text"] = rehyd
					mutated = true
				}
			}
		case "response.function_call_arguments.delta":
			if args, ok := obj["delta"].(string); ok && args != "" {
				out := st.get("openai:responses:args", true).Push(args)
				if out != args {
					obj["delta"] = out
					mutated = true
				}
			}
		case "response.output_text.done":
			if txt, ok := obj["text"].(string); ok && st.sess != nil && st.sess.HasTokens() {
				if rehyd := st.sess.Rehydrate(txt); rehyd != txt {
					obj["text"] = rehyd
					mutated = true
				}
			}
		case "response.function_call_arguments.done":
			if args, ok := obj["arguments"].(string); ok && st.sess != nil && st.sess.HasTokens() {
				if rehyd, err := schema.RehydrateJSON([]byte(args), st.sess); err == nil {
					if string(rehyd) != args {
						obj["arguments"] = string(rehyd)
						mutated = true
					}
				} else if rehyd := st.sess.RehydrateJSONFragment(args); rehyd != args {
					obj["arguments"] = rehyd
					mutated = true
				}
			}
		case "response.content_part.done", "response.output_item.done", "response.completed", "response.incomplete":
			if st.sess != nil && st.sess.HasTokens() {
				if raw, err := marshalCompact(obj); err == nil {
					if rehyd, err := schema.RehydrateJSON(raw, st.sess); err == nil && !bytes.Equal(rehyd, raw) {
						dec := json.NewDecoder(bytes.NewReader(rehyd))
						dec.UseNumber()
						var updated map[string]any
						if err := dec.Decode(&updated); err == nil {
							for k := range obj {
								delete(obj, k)
							}
							for k, v := range updated {
								obj[k] = v
							}
							mutated = true
						}
					}
				}
			}
		}
	}

	// 4. Gemini SSE chunks (text + functionCall.args)
	if cands, ok := obj["candidates"].([]any); ok {
		for _, c := range cands {
			cm, ok := c.(map[string]any)
			if !ok {
				continue
			}
			content, ok := cm["content"].(map[string]any)
			if !ok {
				continue
			}
			parts, ok := content["parts"].([]any)
			if !ok {
				continue
			}
			for _, p := range parts {
				pm, ok := p.(map[string]any)
				if !ok {
					continue
				}
				if txt, ok := pm["text"].(string); ok && txt != "" {
					chanKey := "gemini:text"
					if thought, _ := pm["thought"].(bool); thought {
						chanKey = "gemini:thought"
					}
					out := st.get(chanKey, false).Push(txt)
					if out != txt {
						pm["text"] = out
						mutated = true
					}
				}
				if fc, ok := pm["functionCall"].(map[string]any); ok && st.sess != nil && st.sess.HasTokens() {
					if raw, err := marshalCompact(fc); err == nil {
						if rehyd, err := schema.RehydrateJSON(raw, st.sess); err == nil && !bytes.Equal(rehyd, raw) {
							dec := json.NewDecoder(bytes.NewReader(rehyd))
							dec.UseNumber()
							var updated map[string]any
							if err := dec.Decode(&updated); err == nil {
								pm["functionCall"] = updated
								mutated = true
							}
						}
					}
				}
			}
		}
	}

	return mutated
}

func readLineBounded(br *bufio.Reader, limit int) (string, error) {
	var b strings.Builder
	for {
		frag, isPrefix, err := br.ReadLine()
		if len(frag) > 0 {
			if b.Len()+len(frag) > limit {
				return "", errors.New("SSE line exceeded maximum allowed size")
			}
			b.Write(frag)
		}
		if err != nil {
			return b.String(), err
		}
		if !isPrefix {
			return b.String(), nil
		}
	}
}

func marshalCompact(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func intFromAny(v any, fallback int) int {
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return int(i)
		}
	case float64:
		return int(n)
	case int:
		return n
	}
	return fallback
}

func fallbackStr(v, fb string) string {
	if v != "" {
		return v
	}
	return fb
}

func fallbackAny(v, fb any) any {
	if v != nil {
		return v
	}
	return fb
}
