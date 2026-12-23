# Airlock round 2 — adversarial review

Date: 2026-12-22
Base HEAD: a674668
Scope reviewed: 6 modified files + 3 new round-2 test files (detector identity/person rules,
schema walker, SSE rehydration, README). Production gate was shut down throughout;
no production repoint, no firewall change.

## Verdict

PASS for the stated round-2 categories, with residual gaps below. No gap found in the
categories the round claims to mask, in the live canary, or in `go vet` / `go test -race ./...`
(all packages ok).

## Live canary (evidence)

- Throwaway gate on a spare loopback port (62702), temp policy copied from the existing
  `accounting-cloud` workflow (`cloud_gated`, format-preserving tokens on), temp audit log
  and temp encrypted vault, upstream pointed at a capture shim (62703) that forwarded to
  CLIProxyAPI on 127.0.0.1:8317. Keys read from existing config on the Mac, never printed.
  Test gate shut down after; port verified closed; temp dir removed.
- Canary values were generated programmatically on the Mac, assembled from parts; no full
  synthetic identity string was written into any script. 16 labeled values covering:
  Titlecase / reversed / ALL-CAPS / labeled-lowercase person name, snake_case and camelCase
  lexicon name, email, dashed / dotted / bare SSN, bare ISO and written DOB, dotted and bare
  phone, lowercase street address, PO Box — plus a snake_case name as a metadata object key.
- Model: `muse-spark-1.3-contributor`, confirmed in both the captured gate-to-shim request
  body and the response. Route: `/w/accounting-cloud/cliproxy/v1/chat/completions`,
  capture path `/v1/chat/completions`, HTTP 200, audit action `redact_forward`,
  no raw canary in the audit log.
- Capture proof: zero of the 16 raw canaries and zero component substrings (name parts,
  email domain, street word, digit-only SSN/phone forms) appeared anywhere in the captured
  request path, headers (auth excluded), or body. 18 `AIRLOCK_` markers were present in the
  captured body (remaining values were format-preserving placeholders).
- Exact rehydration: all 16 labeled lines returned character-for-character in the response
  content; no `AIRLOCK_` token remained.
- Earlier attempts are part of the record: with `max_tokens=600` the contributor model spent
  the budget on reasoning and returned empty content (capture still showed zero leaks, 3/3);
  one attempt merged two JSON keys and one returned 15/16 values. Rehydration therefore
  depends on the model copying tokens/placeholders exactly — see gap 9.

## Adversarial gaps (probed, not hypothetical)

Probes were run against the built gate with a canned shim (no upstream call) and via
`airlock scan`; only counts/booleans were recorded, never the probe values.

1. **Read-only protocol/opaque fields forward plaintext redact-category data.**
   A person name placed in a thinking block `signature`, in `encrypted_content`, in
   `redacted_thinking.data`, in the `model` field, in a tool definition `name`, or in a
   tool-use `id` was forwarded raw (HTTP 200, capture contained the raw value). An SSN in a
   `signature` was likewise forwarded. Secrets still hard-block in these fields, and genuine
   provider-encrypted payloads cannot be scrubbed — but `model`, tool `name`, and `id` are
   client-controlled strings, not opaque payloads, and the gate trusts the field name alone.
   Fix direction: validate shape/length for opaque fields and fail closed (or drop) on
   redact-category hits instead of forwarding; scrub or reject PII in model/tool/id fields.
2. **Non-lexicon names in non-Titlecase forms miss.** Lowercase, snake_case, camelCase, and
   dotted forms of an invented (non-lexicon) name produced zero findings, as did a single
   unlabeled given name and a name glued into a code identifier. The lexicon is finite
   (~150 given names, ~180 surnames), so coverage is uneven across populations. Titlecase,
   caps, reversed, labeled, and lexicon forms all mask, including tab/newline/double-space
   splits and zero-width-joined forms.
3. **Simple obfuscations miss.** Unicode-digit SSN, digit-spaced SSN and phone, and
   bracketed `[at]`/`[dot]` email produced zero findings. Shadow scanning covers Unicode
   format characters, percent-decoding, and base64, but not these.
4. **Bare-DOB window is hardcoded 1900-2026.** ISO dates in 2027+ and before 1900 are not
   masked as DOB (the rule ages out next year), while every bare date inside the window is
   masked — including ordinary accounting invoice/due dates on `accounting-cloud`, which
   breaks date arithmetic for the cloud model.
5. **Address coverage is partial.** Street address without a suffix, rural-route address,
   ZIP alone, and city/state without ZIP are not masked as addresses (city/state was only
   partially masked as a reversed person name). `P.O. Box #<number>` is masked only in part
   by the person-initial rule, leaving the box number in the forwarded text.
6. **Thinking-signature handling is narrow.** The signature is dropped only when the
   `thinking`/`text` fields mutate and the block is not inside a user-data container
   (`input`/`args`/`arguments`/`response`/`metadata`); mutation in other fields, or nesting
   in user data, forwards a now-invalid signature. Conversely, a mutated thinking block
   without a signature may be rejected on Anthropic replay — that path was not live-tested.
7. **Key renaming has inexact edges.** On collision the renamed key gets a `_2`/`_x` suffix
   that is not vaulted, so rehydration restores `<original>_2`, not the original key.
   Renamed keys can also break upstream schema/tool-input validation, and rehydration only
   happens if the model echoes the token key. Separately, `processKey` returns a raw key
   when an earlier block finding exists — safe only because the request then blocks; the
   invariant is fragile if block handling ever changes.
8. **SSE rehydration covers named delta channels only.** Anthropic `content_block_start`
   initial text/thinking, `signature_delta`, OpenAI refusal/audio deltas, Responses
   reasoning-summary-part-added events, and Gemini thought-signature/function-response parts
   are not rehydrated, so tokens can reach the client un-restored on those channels
   (utility failure, not a raw leak). Synthetic flush events also omit some fields strict
   clients may expect (e.g. finish reason).
9. **Rehydration depends on exact model copying.** Fuzzy restoration exists for `AIRLOCK_`
   tokens, but format-preserving placeholders (fake SSN/phone/email) have no fuzzy fallback
   if the model reformats them, and placeholder SSN/phone shapes can trigger model refusal
   or be treated as real. Observed live: empty content at low `max_tokens`, merged keys,
   and a 15/16 attempt.
10. **False-positive / utility cost in accounting.** Generic Titlecase person masking plus
    bare-date, bare-9-digit, and bare-10-digit masking will tokenize vendor names, dates,
    and order/account numbers that lack the exempting context keywords; the accounting
    stoplist is finite. This is the deliberate privacy/utility trade, but it is unmeasured
    on real accounting payloads.
11. **Canary scope limits.** Live proof is one non-streaming chat-completions request
    (user text + metadata key) through the contributor model. Thinking/tool/Gemini/Anthropic
    scrubbing and all SSE channels are unit-tested only; Anthropic thinking replay, vault
    restart rehydration, and large-payload detector performance were not measured live.
    The shim proves zero raw canaries left the gate; it cannot prove what CLIProxyAPI or
    the provider does downstream of the forwarded (redacted) body.
12. **Token metadata leakage.** Deterministic per-session tokens and format-preserving
    counters reveal category, count, and ordering of redacted values to the provider.
    Inherent to reversible redaction, worth stating.

## What was verified clean

- All 16 canary categories masked before egress; exact rehydration; contributor model;
  audit log contained no raw canary; temp vault/audit created and removed with the test gate.
- Structural probes: name in message text, metadata `signature` value, snake_case lexicon
  object key, `user` field, and thinking nested in a tool result were all masked;
  mutated thinking dropped its signature; accounting Titlecase phrases
  (Accounts Payable, General Ledger, etc.) produced no person findings.
- `go vet ./...` and `go test -race ./...` pass on the Mac.
