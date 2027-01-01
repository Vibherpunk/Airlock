# Airlock

Airlock is a fail-closed local egress gate for AI agent harnesses. It runs on `127.0.0.1:8440` between local agents (Goose, Hermes, Amuse, and Muse) and model endpoints, separating workflows that can call cloud APIs from workflows that stay on local hardware.

It compiles to a single Go binary with zero third-party runtime dependencies. Reversible entity mappings stay in RAM with a default 2-hour TTL, and `audit.jsonl` records only metadata (`0600`).

## Intent

Most agent setups reuse one provider config for everything: TypeScript refactors, QuickBooks exports, tax returns, lab results. Without a boundary between them, one accidental file read or pasted snippet sends credentials, account numbers, SSNs, or medical records to a cloud inference API.

Airlock routes traffic automatically with **`auto` (System 1) mode** as the default for `coding` and `personal`, plus explicit `local_only` lanes (`accounting`, `finance`, `health`, `identity`). Any workflow can also be switched in `policy.json` or `airlock ui`:

| Workflow | Default mode | Cloud egress | Behavior |
| --- | --- | --- | --- |
| `coding`, `personal` | `auto` | Automatic per-turn | Hard-blocks live credentials (`secret`, `403`; JWTs excepted, see JWT policy). Silently diverts sensitive domains (`identity`, `health`, `finance`, multimodal, or optional `enable_system1_router` `oMLX` classification) to local `oMLX` (auto-translating `/v1/responses` → `/v1/chat/completions`). Sanitizes & restores remaining PII, entities, cards, accounts, and paths on cloud egress. |
| `accounting-cloud`, `personal-cloud` | `cloud_gated` | Allowed after sanitization | Hard-blocks live secrets (`secret`; JWTs excepted, see JWT policy). Multimodal attachment parts are stripped to a `[image removed by Airlock]` text placeholder and the request forwards (images never leave the machine; a secret inside a stripped part still hard-blocks, and anything unstrippable still `403`s) — set `allow_multimodal=true` only if images must reach the provider unmasked. Reversibly sanitizes PII, typed entities (`entity`, `person`, `org`, `product`, `project`, `address`), paths, identity, health, finance, cards/accounts, heuristic high-entropy strings, and `KEY=value` assignments in the encrypted vault, restoring them locally on response. |
| `accounting`, `finance`, `health`, `identity` (or `/local/` provider) | `local_only` | Blocked | Routes exclusively to the local loopback backend (`127.0.0.1:8000`, oMLX) so direct QBO/ledger/medical MCP tool calls never leave the machine. Hard-blocks live secrets. Fails closed with HTTP `503` if local inference is down. |
| Any workflow set to `block_only` | `block_only` (opt-in) | Allowed if clean | Disables redaction and rejects any request matching either `block_categories` or `redact_categories` with HTTP `403`. |

On every `cloud_gated` request, hard-block content rules run before an upstream socket opens, so a prompt containing a live Stripe key, AWS key, or PEM returns `403`; a JWT in ordinary text is reversibly redacted (see JWT policy below), while PII, financials, health records, identity docs, `.env` assignments, and heuristic strings are reversibly sanitized so cloud models never ingest raw confidential values and multi-turn agent sessions keep working.

## Why a local gate instead of Tinfoil or RedPill

[Tinfoil](https://tinfoil.sh) and [RedPill](https://redpill.ai) (running over Phala Cloud and similar hosts) execute inference inside hardware Trusted Execution Environments (AMD SEV-SNP, Intel TDX, and NVIDIA Confidential Computing on Hopper and Blackwell GPUs) with remote attestation and enclave-terminated encryption. That protects prompts from the cloud host during inference, which solves a different layer than an egress gate.

### Closed frontier models

TEE hosts can only serve open-weight models loaded into their enclaves (Llama, DeepSeek, Qwen). If you route `coding` traffic to closed APIs from Anthropic, OpenAI, or Google, Tinfoil and RedPill cannot wrap those endpoints. You still need a local policy check before requests leave the machine.

### Credential leaks

A TEE does not stop an agent from sending an `.env` dump, a database URI, or an API key in an outbound prompt. Airlock returns HTTP `403` on format-specific outbound credentials (provider keys, PEMs) and reversibly redacts JWTs and generic `KEY=value` credential assignments so raw values never leave the host. (Local harnesses can still read local files into their own transcripts before calling Airlock; Airlock enforces the HTTP egress boundary.)

### Network egress and local hardware

With confidential compute, raw financial and medical records still cross the network to someone else's machine, and you trust silicon vendors, firmware, attestation verification chains, and enclave releases. When local weights on Apple Silicon (`oMLX` serving `Qwen3.6-35B-A3B-oQ3e-mtp` on `127.0.0.1:8000`) handle `health`, `identity`, `finance`, `accounting`, and `personal` work well enough, keeping those workflows on loopback avoids network egress and per-token billing altogether.

If you want attested remote inference for open-weight models on `coding` or `accounting-cloud`, you can point an Airlock upstream at a TEE provider endpoint.

## Architecture

![Airlock architecture diagram](docs/architecture.svg)

### Request and response pipeline

```mermaid
flowchart TD
    subgraph Harnesses["Local harnesses"]
        G["Goose"]
        H["Hermes"]
        A["Amuse / Muse"]
    end

    subgraph Gate["Airlock (127.0.0.1:8440)"]
        P["Perimeter checks\nHost allowlist, Origin/Sec-Fetch block,\nstrict path & query, gzip decode, 10 MiB cap"]
        R{"Mode or /local/?"}
        JL["Local check\nReject /v1/messages, /v1beta, /v1/responses;\nblock live secrets if enabled"]
        JC["Strict JSON AST + detectors\nNo duplicate keys, 64-bit numbers,\nkeys/numbers/kv context, multimodal check"]
        V["RAM session vault\nPII, entities, paths, identity, health,\nfinance, cards/accounts, heuristic/env secrets"]
        RE["Response rehydration\nSSE event-block sliding window\nor JSON AST restore"]
        L["Metadata audit log\naudit.jsonl (0600)"]
    end

    LOC["Local oMLX\n127.0.0.1:8000/v1\n(Pinned loopback IP:port)"]
    CLD["Cloud APIs\nOpenAI, Anthropic, OpenRouter,\nGemini, OpenCode, Meta"]
    BLK["HTTP 400 / 403 / 503\nFail-closed block"]

    G --> P
    H --> P
    A --> P
    P -->|"invalid host, path, query, encoding"| BLK
    P --> R

    R -->|"local_only or /local/"| JL
    JL -->|"blocked protocol or secret"| BLK
    JL -->|"clean"| LOC
    LOC -->|"unreachable -> 503"| BLK

    R -->|"cloud_gated / block_only"| JC
    JC -->|"secret / ID / finance / health / media / dup key"| BLK
    JC -->|"block_only clean"| CLD
    JC -->|"cloud_gated clean"| V --> CLD
    CLD --> RE

    P -.-> L
    JL -.-> L
    JC -.-> L
```

### Workflow routing and hard-block rules

```mermaid
flowchart TD
    REQ["Inbound request\n/h/&lt;harness&gt;/w/&lt;workflow&gt;/&lt;provider&gt;/..."]
    W{"Workflow mode\n(or /local/ provider)"}
    L1{"Blacklisted protocol?\n(/v1/messages, /v1beta, /v1/responses)"}
    L2{"Live secret detected?\n(block_secrets_on_local)"}
    L3{"Local oMLX reachable on\npinned loopback IP:port?"}
    C1{"Strict JSON + headers + query + path\nfree of blocked categories & media?"}
    C2{"Mode == cloud_gated?"}
    RED["Redact PII, entities, paths, identity, health,\nfinance, heuristic/env secrets (all content types; drop signature if thinking mutated)"]
    GO_LOC["Strip cloud auth headers;\nrewrite model when diverting\nfrom cloud provider or override set"]
    GO_CLD["Forward canonical JSON to cloud\n(CheckRedirect disabled)\nRehydrate SSE or JSON responses"]
    ERR403["HTTP 403 Blocked"]
    ERR503["HTTP 503 Fail-closed\n(never spills to cloud)"]

    REQ --> W
    W -->|"local_only\n(accounting, finance, health,\nidentity) or /local/ provider"| L1
    L1 -->|"Yes"| ERR403
    L1 -->|"No"| L2
    L2 -->|"Yes"| ERR403
    L2 -->|"No"| L3
    L3 -->|"No"| ERR503
    L3 -->|"Yes"| GO_LOC

    W -->|"cloud_gated / block_only\n(coding, personal, *-cloud)"| C1
    C1 -->|"No"| ERR403
    C1 -->|"Yes"| C2
    C2 -->|"Yes"| RED --> GO_CLD
    C2 -->|"No (block_only)"| GO_CLD
```

## Design choices

### Hard-block format-specific credentials, sanitize confidential data

Airlock never vaults or tokenizes format-specific credentials (`secret`: provider keys like `sk_live_`, `ghp_`, AWS, PEMs)—those always hard-block (`403`). Rehydrating a live provider secret turns indirect prompt injection into exfiltration if an agent echoes it into a shell tool. Keep credentials in environment variables or a secret manager and pass variable names like `$STRIPE_KEY` to agents.

**JWT policy (exception):** JWTs are reversibly redacted, not hard-blocked, when a vault session exists. Provider reasoning/history tokens are JWT-shaped, and hard-blocking them breaks multi-turn sessions; redaction keeps the raw token off the wire and restores it locally on response. The exception covers all JWTs in ordinary text regardless of issuer — including a real auth token pasted into a prompt, which is vaulted and rehydrated rather than hard-blocked; that trade is accepted explicitly, not narrow by provenance. The field-location boundary is narrow: a JWT (or any redact-category value — person name, SSN, …) in a read-only protocol field (`model`, `role`, tool `name`, `signature`, `encrypted_content`, `redacted_thinking.data`, `cache_control.type`, …) fails closed with `403`, because redacting there would corrupt the field and forwarding raw would leak; legitimate model/role/tool names produce no finding and pass untouched. Correlation ids (`id`, `tool_call_id`, `tool_use_id`, `call_id`) redact in place — deterministic vault tokens preserve tool-call pairing. A JWT in a typed thinking `signature` or reasoning `encrypted_content` is dropped rather than forwarded. In `block_only` mode and `local_only` secret checks (no vault session), JWTs hard-block like other secrets.

To allow all workflows (including `finance`, `accounting`, `health`, `identity`, and `personal`) to work safely with cloud models without breaking harnesses, `cloud_gated` workflows reversibly sanitize PII (`pii_contact`), configured entities (`entity`), sensitive paths (`path`), identity docs (`identity`), health/PHI (`health`), financial data (`finance`, `finance_card`, `finance_account`), generic `KEY=value` assignments (`secret_assignment`), and high-entropy heuristics (`secret_heuristic`)—replacing them with `AIRLOCK_*` tokens outbound and restoring them locally on response.

### Offline table sanitization instead of HTTP currency scaling

Multiplying `$`-prefixed numbers by a session scalar inside an HTTP proxy leaks the scalar against known constants (like IRS thresholds or SaaS pricing), breaks progressive tax brackets, drifts pennies on round-trips, and mangles bash or awk variables (`$1`, `$2`). Keep sensitive financial prompts on `local_only`. When you deliberately want to share anonymized tabular data with a cloud model, run `airlock sanitize-table` offline on named CSV columns.

### Strict JSON AST inspection

`InspectAndSanitize` rejects duplicate JSON keys at the top level and preserves 64-bit integers with `json.Number`. It scans object keys, numeric values, and `key=value` pairs for hard-block categories (catching `{"aws_secret_access_key": "..."}`, `{"mrn": "99482104"}`, and `{"resourceType": "Patient"}`), and parses stringified JSON inside OpenAI `tool_calls[].function.arguments`. Shadow scans (Unicode `Cf` stripping, lossy `%XX` decoding bounded at 8 nested levels, and base64 decoding up to the first and last 64 KiB of large blobs) cover every policy category, including `person`/`pii_contact`/`entity`/`org`/`address`: a base64-encoded name, email, or phone whole-value redacts (or diverts/blocks per workflow policy) instead of forwarding a decodable suffix. Bracketed/word-form emails (`jane [at] acme [dot] io`, `jane(at)acme.io`, `jane at mail dot acme dot guru` with subdomains and any alphabetic IANA-ish TLD — `zip`/`mov`/`ing`/`phd`/`foo`/`meme`/`prof` included — gated by the prose brake, not a TLD allowlist; a non-lexicon mailbox local such as `marcus at acme dot io` counts, while `meet at noon dot museum` stays clean), name slugs joined by any of `-._/+~:;|\=&#@*,()[]{}<>!?%^$` plus backtick, apostrophe, and double quote (curly quote forms shadow-normalize to the same separators), including across a mime `;` parameter boundary; a configured custom entity matches across the same separator class (``zorblax`holdings``, `zorblax'holdings`, `zorblax"holdings`), hex-encoded PII (the decoded form gets a full detector rescan, so decoded bracketed-email, reversed-name, slug, custom-entity, and DOB forms all count), hyphen/dotted MACs, unhyphenated UUIDs, leading-zero and hex-octet IPv4, and digit-stream SSN/phone numbers separated by any of `[\s\-._/\\|:;,()\[\]{}+~*]` are masked as direct spans. Bare DOB masking is bounded dynamically to [1900, today] with a rolling two-digit-year pivot, so future scheduling dates pass and the bound never ages out; a dated model ID (`gpt-4.1-2025-04-14`) is exempt only when its suffix year is at least 2020 and inside the rolling current-7 window, its prefix starts with a letter and carries a digit or separator, and it carries no name slug or person-record label (`user-1-…`, `account-1-…`, `customer1-…`, `patient1-…`, `dob1-…` never exempt). Two-digit-year DOBs mask in slash, dash, and dot forms (`7/19/84`, `7-19-84`, `7.19.84`) with version-shape brakes (`ernie-4.5-21b`, `version 4.1.2025`, dotted quad chains pass). YMD/DMY/MDY DOBs with a four-digit year mask in single- or double-digit month/day and any mix of `-`/`/`/`.`/`_`/space separators (`1984_7_19`, `1984.7.19`, `1984-07_19`, `1984-07 19`, `19_7_1984`, `7.19.1984`), as do YY-MM-DD (`84-07-19`), underscore (`7_19_84`), and spaced (`7 19 84`, `1984 7 19`) forms, labeled or bare, with brakes for version/build/section/order/page labels, quantity units, longer number runs, and both-single-digit version shapes (`build 84-07-19`, `order 7 19 84 items`, `v4_1_2025`, `version 19_7_1984`, `version_1984-07_19` pass). A rejected overlapping date window never swallows a real DOB that starts inside it: `gpt-4.1-1984-07-19` (and the `claude-3.5-…`/`llama-3.3-…` family) blocks in the model field and redacts in text, because the old suffix year earns no dated-model exemption. The same holds for underscore, dot, single-digit, and mixed-separator suffixes (`gpt-4.1_1984_07_19`, `gpt-4.1.1984.7.19`, `gpt-4.1_19_7_1984`, `gpt-4.1-1984-07_19`); the recent-year forms in the same shapes (`gpt-4.1_2025_04_14`, `gpt-4.1.2025.4.14`, `gpt-4.1-2025_04-14`) are dated model IDs and pass. Metasyntactic placeholder code (`foo(bar,baz)`) is not a person pair.

### Protocol vocabulary scan-and-pass; data-URI and inline payloads

Mime, `type`, and `model` fields are scan-and-pass, not allowlist-or-block: known vocabulary passes (`application/vnd.github+json`, docker/OCI manifest types, `application/vnd.google-apps.*`, Office Open XML types such as `application/vnd.openxmlformats-officedocument.wordprocessingml.document`, `application/x-parquet`, `text/x-go`, `Qwen/Qwen2.5-Coder-32B-Instruct`, `minimax/minimax-m2`, `baidu/ernie-4.5-21b-a3b`, domain types such as `credit-card`/`date-time` in tool input), unknown-but-clean vocabulary passes too (including `vnd.*`/`x-*` subtypes such as `application/vnd.zorblax-thing` and `+json`/`+xml`/`+zip` structured suffixes with clean tokens), and a value blocks only on a sensitive finding — name slug (mime values are scanned whole, parameters included, so `application/x-jane;public` blocks), custom entity (including slug form: a configured `Zorblax Holdings` blocks as `zorblax-holdings` in model/type/mime), email, date/DOB, SSN, secret, or another policy category. Unknown values that pass are counted in audit by kind (`unknown_vocab_passed_mime`/`_type`/`_model`) and mime kinds audit-collapse to `type/other`; the values themselves never enter the log.

Data URIs and `inlineData.data`/`source.data` payloads are decoded and scanned by sibling mime: textual payloads (`text/*`, `image/svg+xml`, `+json`, `+xml`, CSV, and other text-shaped subtypes) decode in full, redact in the decoded form, and re-encode in the original encoding (base64/percent/plain), with clean payloads forwarding byte-for-byte; binary payloads (image/audio/video/font/model, PDF, archives, octet-stream) have their printable strings (ASCII/UTF-8 and UTF-16 runs) and encoded forms inside them (base64/hex/percent blobs, including magic-prefix-glued blobs) scanned, and a sensitive finding blocks — or diverts to the local backend on auto workflows that divert multimodal. Header parameters (`name=`, `filename=`) are scrubbed as before, and a name split across a data-URI header `;` boundary blocks. Base64 payloads get strict decode validation (alphabet, padding, canonical trailing bits) plus a raw scan: plain text in an `inlineData` field (`text/plain` data `Jane Public`) is raw-scanned and redacted instead of leniently decoding to gibberish and forwarding, while explicitly declared base64 (data-URI `;base64`, `source` type `base64`) with a non-base64 payload fails closed.

### Thinking, reasoning, and tool blocks are scrubbed like text

Airlock reversibly sanitizes every message content type — text, `thinking`, reasoning summaries/`reasoning_content`, `tool_use` input, `tool_result`, function-call arguments/output, and Gemini thought/function parts — plus object keys containing PII (renamed to vault tokens and restored on rehydration). If a thinking block is mutated, its now-invalid cryptographic `signature` is dropped rather than forwarded; unmutated thinking keeps its signature. `redacted_thinking.data` and `encrypted_content` are provider-encrypted opaque payloads with no plaintext to scrub; they are still scanned, and redact-category content found there fails closed rather than forwarding raw (field names are client-controlled, not proof of opacity). Person names are masked across case, reversed, hyphenated, accented, Mc/Mac/O'Brien, middle-name/initial, whitespace-split, labeled-single, and snake_case/camelCase-key forms, with an accounting/business stoplist (Accounts Payable, General Ledger, …) against false positives; bare DOB, dotted/bare SSN, bare/dotted phone, lowercase addresses, and PO Boxes are masked too. Secrets remain hard-blocked in every block type, except JWTs in ordinary text, which are reversibly redacted (see JWT policy above).

### Event-block SSE & fuzzy rehydration

`RehydrateSSE` buffers each complete SSE event block rather than processing isolated lines. A per-channel sliding window holds trailing `AIRLOCK_` and synthetic-token prefixes until the full token arrives, escapes replacement strings inside tool `arguments` and `partial_json`, and flushes before `finish_reason`, `content_block_stop`, `message_stop`, or `[DONE]` (Gemini text flushes at EOF). Non-streaming JSON responses run through `RehydrateJSON`, which restores tokens at the AST string level. Both paths include a case- and separator-tolerant fallback (`airlock_ent_01`, `AIRLOCK-ENT-01`, `airlock ent 01`) in case a cloud model reformats a placeholder.

### Format-preserving tokens, encrypted vault persistence, and local NER

- **Format-preserving placeholders (`format_preserving_tokens: true` by default):** Emails become `contact_01@example.com`, phone numbers become `+1-555-010-0001`, Luhn-validated cards become synthetic Luhn-valid `4000-0000-0000-0010` (exempted from re-detection to prevent double-redaction), and 9-digit SSNs become reserved `900-00-0001` so cloud models and schema validators treat them as normal values without tripping on `.invalid` domains.
- **Typed entity tags:** `custom_entities` supports `category` values `"entity"` (`AIRLOCK_ENT_*`), `"person"` (`AIRLOCK_PERSON_*`), `"org"` (`AIRLOCK_ORG_*`), `"product"` (`AIRLOCK_PROD_*`), `"project"` (`AIRLOCK_PROJ_*`), and `"address"` (`AIRLOCK_ADDR_*`).
- **AES-256-GCM session persistence (`vault_persist_path` / `vault_key_path`):** Active session mappings persist encrypted at `~/.local/state/airlock/vault.enc` (`0600`, `flock`-synchronized across daemon and CLI) with an auto-generated 32-byte key at `~/.config/airlock/vault.key` (`0600`) so multi-turn threads and `airlock vault <stage|resolve|purge>` handles survive daemon restarts within `session_ttl_seconds`. Clear `vault_persist_path` for strictly RAM-only sessions.
- **Local vault handles (`airlock vault stage|resolve|purge`):** Stage sensitive identifiers into the encrypted vault, pass opaque handles to cloud models (or Code-Mode scripts), resolve locally at tool execution time, and purge when finished. (For QBO/raw dollar ledgers, pair with `airlock sanitize-table` or `local_only` / Code-Mode so raw amounts never cross to cloud.)
- **Optional local NER (`enable_local_ner: true`):** When enabled, Airlock queries your local `oMLX` backend (`local.base_url`) with a 2.5s timeout to detect unlisted `person`, `org`, and `address` strings verbatim before vaulting, failing open to regex/entity rules if local inference is unavailable.

### Perimeter guards and decompression

Airlock binds strictly to loopback (`127.0.0.1`, `localhost`, or `::1`), rejects non-allowlisted `Host` headers (plus any configured `extra_allowed_hosts`) and browser `Origin` / `Sec-Fetch-*` headers, disables HTTP redirect following on both upstream clients, pins `local_only` dials to the exact configured loopback IP and port, decompresses `gzip` request bodies before inspection, and fails closed on `br` or stacked `Content-Encoding` headers. Optional gate authentication (`require_auth: true` with `X-Airlock-Token`) and conversation-scoped session isolation (`X-Airlock-Session`, `prompt_cache_key`, or first-message fingerprint) are built in.

### Metadata-only audit log

`~/.local/state/airlock/audit.jsonl` (`0600`) records timestamps, allowlisted harness/workflow/provider labels, mode, normalized path category, action, rule and category counts, multimodal kinds, HTTP status, and latency. Client-controlled strings never enter the log verbatim: block-context parent keys are allowlisted protocol vocabulary or a truncated SHA-256 plus length (distinct contexts capped per request), audit rule/category/multimodal keys are shape-checked and hashed if non-conforming, and unknown-but-clean mime/type/model vocabulary is counted by kind (`unknown_vocab_passed_*`) with mime kinds collapsed to `type/other`. Bodies, query strings, secrets, and PII are never written to disk.

## Quick start

### Build and initialize

```bash
go test -race ./...
go build -o ~/.local/bin/airlock ./cmd/airlock
airlock init
```

`airlock init` writes `~/.config/airlock/policy.json` (`0600`; pass `--force` to overwrite or `--config` for a custom path). If your `policy.json` defines `upstreams`, `workflows`, `custom_entities`, or `sensitive_paths`, those entries replace the defaults rather than merging onto them, so deleting a cloud upstream actually removes it.

Add private entities under `custom_entities` as `{"value": "Acme Holdings LLC", "category": "entity", "action": "redact"}` (or `"action": "block"`, which maps to the `identity` block category). `sensitive_paths` matches path prefixes preceded by `/`, `~/`, or `\`.

### Run the daemon

Run interactively with `airlock serve [--config path]`, or install the macOS LaunchAgent (edit `/Users/<your-username>` paths inside the plist first if running under a different username):

```bash
cp deploy/com.vibherpunk.airlock.plist ~/Library/LaunchAgents/
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.vibherpunk.airlock.plist
airlock doctor
```

### Wire up Goose, Hermes, Amuse, and Muse

`airlock wrap` strips conflicting parent environment variables (including sibling cloud host variables on `local_only` workflows) before `exec` so stale shell exports do not silently win:

```bash
# Goose: cloud-gated coding vs. local-only finance
airlock wrap goose --workflow coding -- goose
airlock wrap goose --workflow finance -- goose

# Hermes: shell exports or named custom_providers in ~/.hermes/config.yaml
eval "$(airlock env hermes --workflow coding)"
# See deploy/harnesses/hermes.provider.yaml.example for custom_providers with key_env

# Muse CLI (OpenAI, OpenRouter, and Anthropic providers; the built-in Meta provider is
# routed through the gate via the CLI's --base-url override to the CLIProxyAPI relay
# upstream "cliproxy" on 127.0.0.1:8317, and contributor mode is forced off per run.
# `airlock wrap muse` fails closed on --contributor-mode on or a foreign --base-url,
# and `airlock doctor` warns when muse settings or a direct :8317 client bypass the gate)
airlock wrap muse --workflow coding -- muse
airlock wrap muse --workflow health -- muse
```

For Dockerized Amuse (`docker-compose.yml`), add `"host.docker.internal"` to `extra_allowed_hosts` in `~/.config/airlock/policy.json` and point `OPENAI_BASE_URL` at `http://host.docker.internal:8440/h/amuse/w/<workflow>/openai/v1` (or `.../local/v1`). Airlock automatically translates `/v1/responses` requests and SSE/JSON streams to and from `/v1/chat/completions` when routing to local `oMLX`.

### Offline CLI helpers

```bash
# Scan a file or stdin locally without calling a model (exits 2 on findings)
airlock scan ./draft.txt

# Offline column-level CSV anonymization (atomic 0600 writes for both --out and --map)
# Omit --normalize-100 if you want a reversible scalar recorded in --map;
# --normalize-100 is one-way base-100 ratio scaling (only pseudonymized tokens go into --map).
airlock sanitize-table \
  --in ledger.csv \
  --out ledger_anon.csv \
  --drop account_number,routing_number \
  --pseudo vendor,entity \
  --scale amount \
  --map ledger_map.json
```

Other subcommands: `airlock serve [--config path]`, `airlock ui [--config path]` (opens the local control panel at `http://127.0.0.1:8440/ui` in Brave Browser to toggle Airlock on/off, enable/disable providers, set models, cloud `reasoning_effort`, local oMLX thinking budget, and workflow modes), `airlock doctor [--config path]`, and `airlock version`.

## Contributor (trainable) lanes

Airlock can front a trainable Contributor lane: requests pass through the
same detector, vault, and audit pipeline before egress, and placeholders are
rehydrated locally on the response. What the detector catches never reaches
the provider in raw form: person names (case, reversed, hyphenated, accented,
slug, and labeled forms), emails (including bracketed and word-form), phones,
SSNs (dashed, dotted, bare, and digit-stream), dates of birth, addresses and
PO Boxes, account/routing and card numbers, bare IPv4/IPv6, UUIDs and MACs,
custom entities (rosters and orgs imported via `custom_entities`), and
obfuscated forms (base64, hex, percent-encoding, Unicode homoglyphs, spaced
digits, nested/stringified JSON, tool arguments, thinking blocks, data URIs
and inline payloads). Format-specific live credentials hard-block with
`403`; JWTs in ordinary text are reversibly redacted, JWTs or other
redact-category values in read-only protocol fields (`model`, `role`, tool
`name`, `signature`, `encrypted_content`) fail closed, and correlation ids
redact deterministically so tool-call pairing survives. The audit log is
metadata-only: client-controlled strings are allowlisted or hashed, never
logged verbatim. Scanning is parallel (bounded worker pool) with an
exact-result cache and singleflight coalescing, so resent conversation
history does not rescan at full cost every turn.

**This is masking, not a hard gate.** Anything the detector misses reaches
the provider raw, and on a trainable lane whatever reaches the provider may
be retained and trained on. Documented residuals are listed under
[Masking limits](#masking-limits-documented-accepted) below: both-dictionary
names with no anchor, bare single lowercase names, unknown-head
reidentification, image pixels/OCR, compressed archive contents, and deeply
nested encodings among them. Import known rosters and orgs as custom
entities to close the open-class name gap, keep client-confidential work on
`local_only` unless the residual risk is explicitly accepted, and never
treat a passing canary as proof that real data cannot leak. Note
`airlock wrap muse` forces contributor mode off for the Muse CLI harness;
fronting a Contributor lane is a per-harness routing decision in
`policy.json`, not a global switch.

### What it scans for — and what that implies it can miss

Airlock is a pattern/context detector, not a semantic understanding of
confidentiality. If a value does not resemble a row below, is not a
configured custom entity or sensitive path, and is not caught by optional
local NER, assume it can pass.

| Scans for | Examples | Imagine it missing |
| --- | --- | --- |
| Live credentials (hard-block) | Known provider key formats, PEM/SSH private keys, bearer tokens, credential-bearing URIs, `KEY=value` secret assignments, high-entropy key-like strings | A novel or low-entropy password/token format, a secret split or paraphrased so no recognizable span remains, or one visible only inside image pixels, a compressed archive, or encoding deeper than the shadow-scan bounds. JWTs are the stated exception: redacted in ordinary text, not hard-blocked. |
| People and contact details | Person-name pairs and labeled/titled/slug/snake_case/camelCase forms; plain, bracketed, and word-form email; US phone forms including digit streams; street addresses, PO Boxes, city/state/ZIP | A bare first or last name, a nickname/initial with no label, both-dictionary-word names with no anchor, a name split by a blank line, non-US phone/address shapes with no recognizable structure, or prose word-form email that looks like an ordinary sentence. |
| Identity and dates | SSN/ITIN/EIN shapes, passport and driver's-license numbers in context, dates of birth in numeric and written forms, VIN and plate-like identifiers in context | Unlabeled foreign/local ID numbers, partial identifiers (last four digits alone), account/order numbers that resemble ordinary references, or a birth date deliberately written as an ambiguous version/quantity shape. |
| Finance | Luhn-valid cards, IBAN, ABA routing, bank/brokerage account numbers in context, SWIFT/BIC in wire context, tax-statement payloads with figures or tax IDs | A bare balance, salary, price, or ledger amount with no account/tax context; an unlabeled account number indistinguishable from an order number; crypto wallet addresses and other asset identifiers with no dedicated rule or custom entity. |
| Health | MRN, NPI, DEA, Medicare MBI, insurance member/group IDs, ICD-10 in clinical context, HL7/FHIR payloads, clinical narrative with patient context | A diagnosis, medication, symptom, or treatment described in ordinary prose with no code, identifier, label, or patient-record context. |
| Organizations and configured entities | `custom_entities` people, orgs, products, projects, addresses, and generic entities, including separator/slug variants; optional local NER for person/org/address | Any client, company, product, project, codename, or deal name you have not configured and NER does not extract. Airlock cannot know an unlisted proper noun is confidential merely because it matters to you. |
| Devices and network identifiers | Bare/contextual IPv4 and IPv6, UUID/GUID, MAC, device UUID in context | Identifiers in protocol-vocabulary fields or unlabelled binary strings where bare ID shapes are exempt, short/opaque IDs with no label or structure, and identifiers rendered only as pixels. |
| Reidentification clues | “Only/one of/superlative/trait + role” descriptions anchored to an organization, place, age, ZIP, or similar quasi-identifier in the same clause | Indirect identification spread across sentences or turns, unknown-head descriptions with no org anchor, bare `one <role> at <org>` counts, or a combination of harmless-looking facts whose uniqueness requires outside knowledge. |
| Local paths | Configured `sensitive_paths` prefixes and path-shaped values caught by policy | A relative filename, project codename, or directory name that is not under a configured sensitive prefix and contains no detectable person/entity/secret. |
| Obfuscated copies | Base64, hex, percent-encoding, Unicode normalization/homoglyphs, spaced digits, stringified/nested JSON, tool arguments, thinking blocks, data URIs and inline payloads within documented bounds | Very short base64, the middle of very large blobs/binaries, percent nesting deeper than 8 levels, compressed archive/PDF contents, image OCR/pixels, and transformations that destroy the original recognizable span. |

The practical rule: configure every roster, client, org, product, project,
codename, and sensitive path you already know is private. Pattern detection
is the safety net for recognizable values, not a substitute for naming the
things only you know are confidential.

Reliability on inference routes: transient gateway/rate-limit statuses
(429/502/503/504, honoring capped Retry-After) and pre-write transport
failures (dial/DNS/refused) retry up to 3 attempts before any response byte
reaches the client; auth failures (401/403) never retry, so a stale key
surfaces immediately in the audit log as "upstream auth rejected (stale
key?)". SSE generation streams are terminal-checked: a stream ending
without a DONE, finish_reason, message_stop, or Responses/Gemini terminal
event aborts as "upstream stream truncated" instead of presenting a
partial answer as complete, and client disconnects are audited as such
rather than as upstream errors.

Performance (measured 2026-12-31, Mac Studio, synthetic payloads):
Airlock's own overhead is milliseconds once warm. Health checks answer in
~0.2 ms median. Scanning runs detector rules in parallel (bounded worker
pool, up to 8 workers) with an exact-result cache (64-byte floor, 8192
entries) and singleflight coalescing, so resent conversation history hits
the cache instead of rescanning: a warm 500 KB many-message history scans
in ~29.5 ms median (~29.9 ms for the append-one-turn pattern), a single
clean 500 KB string in ~5.6 ms, and 2 MB in ~15.6 ms. Cold first-sight
scans cost more: ~137 ms at 100 KB, ~646 ms at 500 KB, ~2.6 s at 2 MB
(~3.0 s for a many-message 500 KB history). Secret-bearing strings are
deliberately never cached. End-to-end latency on a cloud lane is dominated
by context size and the model, not Airlock: a tiny prompt through Airlock
measured ~1.9 s median total on a Contributor lane and ~1.5 s on Ember,
while a local model answered with ~3 ms time-to-first-token and
~150-180 ms total. A multi-minute reply on a ~122k-token history is the
history being resent to a reasoning model (plus any retry queue), with
Airlock adding roughly 30 ms warm; cutting that requires a shorter/fresher
conversation or a local model, not scanner tuning.

Verification: `go vet ./...` and `go test ./...` (including `-race`) cover
synthetic canaries for the forms above, obfuscation variants, read-only-field
blocking, audit sanitization, and cache behavior. Live checks are synthetic
only; no real client data is used to prove masking.

## Limits and OS firewalling

Env-var routing is advisory until the OS blocks direct sockets from agent processes, subprocesses, and unproxied local services.

Local bridges on a workstation (for example `antigravity_bridge` on `:8011`, `amuse-builder-proxy` on `:8126`, or `route-proxy` on `:8765`) talk to cloud endpoints outside Airlock. Airlock excludes `:8011` from default upstreams because that bridge spawns a CLI with direct filesystem access. `airlock doctor` checks those ports and warns when they are listening.

Hardcoded `base_url` entries in `~/.config/goose/custom_providers/*.json` and explicit provider blocks such as `model.provider: antigravity-subscription-directsdk` (`model.base_url: agy://local`) in `~/.hermes/config.yaml` ignore proxy env vars. Point custom providers at Airlock URLs (with `key_env` set for OpenRouter/Anthropic in Hermes) or disable them for sensitive sessions.

macOS `pf` tables resolve hostnames only at load time, which breaks when Cloudflare or Google rotates Anycast IPs. Pair Airlock with an application-layer firewall such as LuLu or Little Snitch that allows outbound port 443 to cloud LLM domains only for `~/.local/bin/airlock` and blocks direct TCP/UDP 443 from agent binaries. A commented `pf` reference template lives in `deploy/pf-airlock.conf`.

### Masking limits (documented, accepted)

Deterministic masking is best-effort against open-class PII; it is not a
hard gate and cannot by itself make a trainable lane safe for client data.
Known limits: names where both words are ordinary dictionary words with no
lexicon anchor or label context; bare single lowercase names;
reidentification with an unknown head noun and no org anchor; bare
`one <role> at <org>` count statements; `version <real IP>` exemption;
blank-line-split names; base64 blobs shorter than 14 chars and the middle
of base64 blobs over 128 KiB are not shadow-scanned; a 32-hex string that
is not structurally a UUID (version/variant nibbles) and carries no
uuid/guid label passes as a possible MD5 hash; word-form email
(`jane at acme dot io`) needs a separator/digit in the local part, a
given-name local part, or non-dictionary local+domain, so plain prose
shapes pass; percent-encoding nested deeper than 8 levels is not
shadow-decoded; a single bare name in a `model`/`type`/mime value with no
pair, label, or entity anchor passes as unknown vocabulary (counted in
audit); binary payload printable-string scanning covers the first and
last 64 KiB of extracted printable text, so the middle of a very large
binary's printable content, compressed archive/document contents
(deflated zip/PDF streams are not decompressed), and PII rendered as
pixels (image OCR) are not scanned; a 12-hex object hash passes only
with an adjacent label (`commit`, `container`, `image`, `build`, `etag`,
`md5`, `snapshot`, …) or a structured hash key, so an unlabelled second
hash in a list masks as a possible MAC; place pairs (`Paris, France`)
pass as geography even if a person shares the name. Fail-closed trades: bare UUID/MAC/IPv4 shapes tokenize
request/device ids in coding traffic, hex-octet quads mask even in prose,
and a redact-category finding in a read-only protocol field blocks the
request instead of forwarding. Protocol-vocabulary fields (`model`/`type`/mime) and unlabelled binary-payload printable strings exempt bare MAC/UUID/IP shapes and high-entropy heuristics (legitimate vocabulary and compressed data contain such tokens), so an identifier placed only there forwards raw. Compensating controls: import known rosters/orgs as
custom entities, and do not count local NER as coverage unless it is
required and fail-closed for the lane.

## License

MIT. `internal/detector/words.txt` is a lowercase wordlist derived from Webster's Second (copyright lapsed), embedded as the dictionary brake for bare-name detection; it is not original Airlock code.
