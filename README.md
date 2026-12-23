# Airlock

Airlock is a fail-closed local egress gate for AI agent harnesses. It runs on `127.0.0.1:8440` between local agents (Goose, Hermes, Amuse, and Muse) and model endpoints, separating workflows that can call cloud APIs from workflows that stay on local hardware.

It compiles to a single Go binary with zero third-party runtime dependencies. Reversible entity mappings stay in RAM with a default 2-hour TTL, and `audit.jsonl` records only metadata (`0600`).

## Intent

Most agent setups reuse one provider config for everything: TypeScript refactors, QuickBooks exports, tax returns, lab results. Without a boundary between them, one accidental file read or pasted snippet sends credentials, account numbers, SSNs, or medical records to a cloud inference API.

Airlock routes traffic automatically with **`auto` (System 1) mode** as the default for `coding` and `personal`, plus explicit `local_only` lanes (`accounting`, `finance`, `health`, `identity`). Any workflow can also be switched in `policy.json` or `airlock ui`:

| Workflow | Default mode | Cloud egress | Behavior |
| --- | --- | --- | --- |
| `coding`, `personal` | `auto` | Automatic per-turn | Hard-blocks live credentials (`secret`, `403`). Silently diverts sensitive domains (`identity`, `health`, `finance`, multimodal, or optional `enable_system1_router` `oMLX` classification) to local `oMLX` (auto-translating `/v1/responses` → `/v1/chat/completions`). Sanitizes & restores remaining PII, entities, cards, accounts, and paths on cloud egress. |
| `accounting-cloud`, `personal-cloud` | `cloud_gated` | Allowed after sanitization | Hard-blocks live secrets (`secret`) and multimodal (`403`). Reversibly sanitizes PII, typed entities (`entity`, `person`, `org`, `product`, `project`, `address`), paths, identity, health, finance, cards/accounts, heuristic high-entropy strings, and `KEY=value` assignments in the encrypted vault, restoring them locally on response. |
| `accounting`, `finance`, `health`, `identity` (or `/local/` provider) | `local_only` | Blocked | Routes exclusively to the local loopback backend (`127.0.0.1:8000`, oMLX) so direct QBO/ledger/medical MCP tool calls never leave the machine. Hard-blocks live secrets. Fails closed with HTTP `503` if local inference is down. |
| Any workflow set to `block_only` | `block_only` (opt-in) | Allowed if clean | Disables redaction and rejects any request matching either `block_categories` or `redact_categories` with HTTP `403`. |

On every `cloud_gated` request, hard-block content rules run before an upstream socket opens, so a prompt containing a live Stripe key, AWS key, PEM, or JWT returns `403`, while PII, financials, health records, identity docs, `.env` assignments, and heuristic strings are reversibly sanitized so cloud models never ingest raw confidential values and multi-turn agent sessions keep working.

## Why a local gate instead of Tinfoil or RedPill

[Tinfoil](https://tinfoil.sh) and [RedPill](https://redpill.ai) (running over Phala Cloud and similar hosts) execute inference inside hardware Trusted Execution Environments (AMD SEV-SNP, Intel TDX, and NVIDIA Confidential Computing on Hopper and Blackwell GPUs) with remote attestation and enclave-terminated encryption. That protects prompts from the cloud host during inference, which solves a different layer than an egress gate.

### Closed frontier models

TEE hosts can only serve open-weight models loaded into their enclaves (Llama, DeepSeek, Qwen). If you route `coding` traffic to closed APIs from Anthropic, OpenAI, or Google, Tinfoil and RedPill cannot wrap those endpoints. You still need a local policy check before requests leave the machine.

### Credential leaks

A TEE does not stop an agent from sending an `.env` dump, a database URI, or an API key in an outbound prompt. Airlock returns HTTP `403` on format-specific outbound credentials (provider keys, PEMs, JWTs) and reversibly redacts generic `KEY=value` credential assignments so raw values never leave the host. (Local harnesses can still read local files into their own transcripts before calling Airlock; Airlock enforces the HTTP egress boundary.)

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

Airlock never vaults or tokenizes format-specific credentials (`secret`: provider keys like `sk_live_`, `ghp_`, AWS, PEMs, JWTs)—those always hard-block (`403`). Rehydrating a live provider secret turns indirect prompt injection into exfiltration if an agent echoes it into a shell tool. Keep credentials in environment variables or a secret manager and pass variable names like `$STRIPE_KEY` to agents.

To allow all workflows (including `finance`, `accounting`, `health`, `identity`, and `personal`) to work safely with cloud models without breaking harnesses, `cloud_gated` workflows reversibly sanitize PII (`pii_contact`), configured entities (`entity`), sensitive paths (`path`), identity docs (`identity`), health/PHI (`health`), financial data (`finance`, `finance_card`, `finance_account`), generic `KEY=value` assignments (`secret_assignment`), and high-entropy heuristics (`secret_heuristic`)—replacing them with `AIRLOCK_*` tokens outbound and restoring them locally on response.

### Offline table sanitization instead of HTTP currency scaling

Multiplying `$`-prefixed numbers by a session scalar inside an HTTP proxy leaks the scalar against known constants (like IRS thresholds or SaaS pricing), breaks progressive tax brackets, drifts pennies on round-trips, and mangles bash or awk variables (`$1`, `$2`). Keep sensitive financial prompts on `local_only`. When you deliberately want to share anonymized tabular data with a cloud model, run `airlock sanitize-table` offline on named CSV columns.

### Strict JSON AST inspection

`InspectAndSanitize` rejects duplicate JSON keys at the top level and preserves 64-bit integers with `json.Number`. It scans object keys, numeric values, and `key=value` pairs for hard-block categories (catching `{"aws_secret_access_key": "..."}`, `{"mrn": "99482104"}`, and `{"resourceType": "Patient"}`), and parses stringified JSON inside OpenAI `tool_calls[].function.arguments`. Shadow scans (Unicode `Cf` stripping, lossy `%XX` decoding, and base64 decoding up to the first and last 64 KiB of large blobs) trigger hard-block rules; obfuscated redact-category strings (`pii_contact`, `entity`, `path`, `identity`, `health`, `finance`, `finance_card`, `finance_account`, `secret_heuristic`, `secret_assignment`) are not redacted via shadow offsets.

### Thinking, reasoning, and tool blocks are scrubbed like text

Airlock reversibly sanitizes every message content type — text, `thinking`, reasoning summaries/`reasoning_content`, `tool_use` input, `tool_result`, function-call arguments/output, and Gemini thought/function parts — plus object keys containing PII (renamed to vault tokens and restored on rehydration). If a thinking block is mutated, its now-invalid cryptographic `signature` is dropped rather than forwarded; unmutated thinking keeps its signature. `redacted_thinking.data` and `encrypted_content` are provider-encrypted opaque payloads with no plaintext to scrub; they are still secret-scanned. Person names are masked across case, reversed, hyphenated, accented, Mc/Mac/O'Brien, middle-name/initial, whitespace-split, labeled-single, and snake_case/camelCase-key forms, with an accounting/business stoplist (Accounts Payable, General Ledger, …) against false positives; bare DOB, dotted/bare SSN, bare/dotted phone, lowercase addresses, and PO Boxes are masked too. Secrets remain hard-blocked in every block type.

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

`~/.local/state/airlock/audit.jsonl` (`0600`) records timestamps, allowlisted harness/workflow/provider labels, mode, normalized path category, action, rule and category counts, multimodal kinds, HTTP status, and latency. Bodies, query strings, secrets, and PII are never written to disk.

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

## Limits and OS firewalling

Env-var routing is advisory until the OS blocks direct sockets from agent processes, subprocesses, and unproxied local services.

Local bridges on a workstation (for example `antigravity_bridge` on `:8011`, `amuse-builder-proxy` on `:8126`, or `route-proxy` on `:8765`) talk to cloud endpoints outside Airlock. Airlock excludes `:8011` from default upstreams because that bridge spawns a CLI with direct filesystem access. `airlock doctor` checks those ports and warns when they are listening.

Hardcoded `base_url` entries in `~/.config/goose/custom_providers/*.json` and explicit provider blocks such as `model.provider: antigravity-subscription-directsdk` (`model.base_url: agy://local`) in `~/.hermes/config.yaml` ignore proxy env vars. Point custom providers at Airlock URLs (with `key_env` set for OpenRouter/Anthropic in Hermes) or disable them for sensitive sessions.

macOS `pf` tables resolve hostnames only at load time, which breaks when Cloudflare or Google rotates Anycast IPs. Pair Airlock with an application-layer firewall such as LuLu or Little Snitch that allows outbound port 443 to cloud LLM domains only for `~/.local/bin/airlock` and blocks direct TCP/UDP 443 from agent binaries. A commented `pf` reference template lives in `deploy/pf-airlock.conf`.

## License

MIT
