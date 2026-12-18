# MCP Gateway

[![ci](https://github.com/akshaydhawan85/mcp-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/akshaydhawan85/mcp-gateway/actions/workflows/ci.yml)

**One endpoint in front of many [Model Context Protocol](https://modelcontextprotocol.io) servers, with the controls you want before an AI agent is allowed to call real tools:** who can call what, how often, with which arguments, and a record of everything that happened.

- Pure Python **standard library**. Built only from the public MCP specification (JSON-RPC 2.0, `initialize`, `tools/list`, `tools/call`, Streamable HTTP).
- Sits between agents/IDEs (clients) and your tool servers (upstreams: local subprocesses or remote HTTP servers).
- API-key authentication, per-client allow/deny rules, **tool-definition pinning**, argument validation, rate limits, timeouts, output redaction and an audit log.
- 44 tests, including real subprocess servers, real HTTP and crash recovery.

```bash
python3 -m mcpgw new-key                       # prints an API key once, plus the SHA-256 for the config
cp examples/config.example.json config.json    # fill in the key_sha256 values
python3 -m mcpgw serve config.json             # http://127.0.0.1:8080/mcp
python3 examples/client_demo.py http://127.0.0.1:8080/mcp <API key>
python3 -m unittest discover -s tests -t .
```

---

## Table of contents

1. [Why a gateway](#why-a-gateway)
2. [How it works](#how-it-works)
3. [What it enforces on every call](#what-it-enforces-on-every-call)
4. [Quick start](#quick-start)
5. [Configuration reference](#configuration-reference)
6. [Protocol reference](#protocol-reference)
7. [Audit log](#audit-log)
8. [Security model](#security-model)
9. [Project layout](#project-layout)
10. [Design decisions](#design-decisions)
11. [Testing](#testing)
12. [Honest limits](#honest-limits)

---

## Why a gateway

MCP lets an agent discover and call tools. That is powerful, and risky: an agent may be tricked by text it reads (prompt injection), a tool server may change its behaviour after you approved it, and a runaway loop can hammer a system. Putting a **single policy point** between agents and tools gives you one place to authenticate callers, limit what each may do, validate input, throttle, redact and keep an audit trail, instead of trusting every tool server and every agent to behave.

```mermaid
flowchart LR
    A1["Agent / IDE<br/>client: reader"] -->|"Bearer key"| GW
    A2["Agent / IDE<br/>client: writer"] -->|"Bearer key"| GW
    subgraph GW["mcpgw: policy gateway"]
      direction TB
      AU["Authenticate<br/>hashed keys"] --> PO["Allow / deny<br/>per client"]
      PO --> PI["Pin check<br/>definition unchanged?"]
      PI --> VA["Validate arguments<br/>against tool schema"]
      VA --> RL["Rate limit<br/>token bucket"]
      RL --> FW["Forward with timeout"]
      FW --> SA["Redact secrets<br/>cap output size"]
      SA --> AL[("Audit log<br/>JSON lines")]
    end
    FW -->|"stdio, minimal env"| U1["Local MCP server<br/>subprocess"]
    FW -->|"HTTP"| U2["Remote MCP server"]
```

Tools from every upstream appear as one catalogue, **namespaced** `<server>__<tool>` (for example `demo__add`), so two servers can both expose a tool called `search` without clashing.

---

## How it works

### One `tools/call`, step by step

```mermaid
sequenceDiagram
    participant C as Client
    participant S as HTTP server
    participant G as Gateway core
    participant U as Upstream MCP server
    C->>S: POST /mcp tools/call demo__add, Bearer key
    S->>S: Origin check, key lookup by SHA-256, size and type limits
    alt bad key
        S-->>C: 401
    end
    S->>G: handle request, client
    G->>G: allow/deny check
    alt denied or unknown
        G-->>C: -32602 "unknown tool", identical for both
    end
    G->>G: definition pin check
    G->>G: validate arguments against inputSchema
    alt invalid
        G-->>C: -32602 with the first problems listed
    end
    G->>G: rate limit
    alt over limit
        G-->>C: -32029 with retryAfterSeconds
    end
    G->>U: tools/call with deadline
    alt timeout or failure
        G-->>C: result isError true, no internals
    end
    U-->>G: result
    G->>G: redact secrets, cap output
    G->>G: write audit record
    G-->>C: result
```

### Pinning, in one picture

```mermaid
stateDiagram-v2
    [*] --> Unseen
    Unseen --> Pinned: first list, fingerprint recorded
    Pinned --> Pinned: same description and schema
    Pinned --> Blocked: description or schema changed
    Blocked --> [*]: hidden from tools/list, calls refused, audit event
    note right of Blocked
        Operator reviews the change,
        then clears the pin
    end note
```

The fingerprint is a SHA-256 of the tool's name, description and input schema. This defends against **tool poisoning / "rug pulls"**, where a server you approved later changes a description to smuggle in instructions for the model.

---

## What it enforces on every call

| Step | Behaviour |
|---|---|
| **Authenticate** | API keys are stored only as SHA-256 hashes and compared in constant time. Browser `Origin` headers are rejected unless allow-listed (the spec's DNS-rebinding defence). |
| **Authorise** | Per-client `allow` and `deny` glob lists (`demo__*`); **deny wins**. A denied tool is indistinguishable from one that does not exist, so the catalogue does not leak. `tools/list` is filtered per client. |
| **Pin** | Tool definitions are pinned on first sight (optionally persisted). A changed definition is hidden and refused until you clear the pin. Descriptions are trimmed to 1,000 characters. |
| **Validate** | Arguments are checked against the tool's own `inputSchema`: types, `required`, `enum`, `const`, min/max, lengths, item counts, `additionalProperties: false`, nested objects, `anyOf`/`oneOf`. `pattern` and `$ref` are ignored on purpose (ReDoS and remote-fetch risk). |
| **Rate-limit** | Token bucket per client (`rate_per_minute`, burst equals the rate). The error carries `retryAfterSeconds`. |
| **Time out** | A deadline per call; a slow tool becomes an `isError` result instead of a hung agent. A cancellation notice is sent upstream. |
| **Sanitise** | Secrets in text results are redacted; total output is capped (default 100 KB) with a truncation marker. |
| **Audit** | One JSON line per call (client, tool, outcome, duration, redacted and truncated arguments). Argument names such as `password` or `token` are always masked. |

Also: stdio upstreams receive **only** `PATH` plus the environment you list (never the gateway's own secrets); `${VAR}` references in config fail loudly when the variable is unset; one dead upstream does not break the others; a crashed subprocess is restarted and re-initialised; internal errors never reach the client.

---

## Quick start

Requirements: Python 3.10+.

```bash
git clone https://github.com/akshaydhawan85/mcp-gateway.git
cd mcp-gateway

python3 -m mcpgw new-key        # run twice for two clients; copy each "key_sha256" into config.json
cp examples/config.example.json config.json
python3 -m mcpgw serve config.json
```

In another terminal:

```bash
python3 examples/client_demo.py http://127.0.0.1:8080/mcp <the API key you generated>
```

Expected output: the server info, the tools your key may see, `add(2, 3) -> 5`, a rejected bad-argument call, and a denied tool reported as `unknown tool`.

The demo upstream (`examples/servers/demo_server.py`) is a tiny MCP server with tools including `echo`, `add`, `notes_add`, a dangerous `delete_everything` (to show deny rules), `slow` (timeouts), `big_output` (size cap) and `leaky_config` (redaction).

Docker: `docker build -t mcpgw .` then mount your config at `/app/config.json`.

---

## Configuration reference

`examples/config.example.json`:

```json
{
  "upstreams": {
    "demo":   { "command": ["python3", "examples/servers/demo_server.py"], "timeout": 10 },
    "remote": { "url": "https://example.com/mcp", "headers": { "Authorization": "Bearer ${REMOTE_TOKEN}" } }
  },
  "clients": {
    "reader": { "key_sha256": "<hash>", "allow": ["demo__echo", "demo__add"], "rate_per_minute": 30 },
    "writer": { "key_sha256": "<hash>", "allow": ["demo__*"], "deny": ["demo__delete_*"], "rate_per_minute": 60 }
  },
  "limits": { "max_output_bytes": 100000, "call_timeout_seconds": 5, "redact_output": true },
  "pin_tools": true,
  "pins_file": "pins.json",
  "audit_log": "audit.jsonl"
}
```

| Key | Meaning |
|---|---|
| `upstreams.<name>` | A **stdio** server (`command` list, optional `env`, `cwd`, `timeout`) **or** an **HTTP** server (`url`, optional `headers`, `timeout`); never both. Names use letters, digits, `-` and `_`, and must not contain `__`. |
| `clients.<name>.key_sha256` | SHA-256 (64 hex chars) of the client's API key. Duplicates are rejected. |
| `clients.<name>.allow` / `deny` | Glob patterns on the namespaced tool name. Default allow is `*`; deny wins. |
| `clients.<name>.rate_per_minute` | Token-bucket rate (default 60). `0` blocks everything. |
| `limits.max_output_bytes` | Cap on returned text per call (default 100,000). |
| `limits.call_timeout_seconds` | Per-call deadline (default: the upstream's `timeout`). |
| `limits.tool_list_ttl_seconds` | How long each upstream's tool list is cached (default 30). |
| `limits.redact_output` | Redact secrets in results (default true). |
| `pin_tools` | Pin tool definitions (default true). `pins_file` persists pins across restarts. |
| `audit_log` | Path of the JSON-lines audit file. |

Environment variables: `HOST` (default `127.0.0.1`), `PORT` (default `8080`), `MCPGW_ALLOWED_ORIGINS` (comma-separated browser origins to accept; default none).

CLI: `python3 -m mcpgw serve CONFIG.json` and `python3 -m mcpgw new-key`.

---

## Protocol reference

The gateway speaks MCP over **HTTP POST `/mcp`** with JSON replies. Supported protocol versions: `2025-06-18`, `2025-03-26`, `2024-11-05` (the client's version is echoed if supported).

| Method | Behaviour |
|---|---|
| `initialize` | Negotiates the version, advertises the `tools` capability. |
| `notifications/*` | Accepted; HTTP `202`, no body. |
| `ping` | Returns `{}`. |
| `tools/list` | The caller's filtered, namespaced catalogue. |
| `tools/call` | The pipeline above. |
| anything else | JSON-RPC `-32601`. |

| HTTP status | When |
|---|---|
| `200` | A JSON-RPC response (which may itself be an error). |
| `202` | A notification or client reply was accepted. |
| `400` | Invalid JSON (`-32700`) or a batch array (batching was removed from the protocol). |
| `401` | Missing or wrong API key; includes `WWW-Authenticate: Bearer`. |
| `403` | `Origin` header not allow-listed. |
| `405` | `GET`/`DELETE` on `/mcp` (no streams or sessions). |
| `413` / `415` | Body over 1 MB / not `application/json`. |

| JSON-RPC code | Meaning |
|---|---|
| `-32602` | Unknown (or denied) tool, or invalid arguments. |
| `-32029` | Rate limit exceeded; `data.retryAfterSeconds` says when to retry. |
| `-32603` | Internal error (no details leaked). |
| result with `isError: true` | The tool failed, timed out, or its upstream was unreachable. |

---

## Audit log

One JSON object per line:

```json
{"ts": 1797545174.559, "event": "tools_call", "client": "writer", "tool": "demo__add", "outcome": "invalid_arguments", "args": {"a": "two"}, "duration_ms": 0.1}
```

`outcome` is one of `ok`, `error`, `denied`, `unknown`, `invalid_arguments`, `rate_limited`, `timeout`, `upstream_error`, `blocked_changed_definition`. Other events: `tools_list`, `auth_failed`, `definition_changed`, `upstream_unavailable`, `internal_error`. Argument values pass through secret redaction and are truncated; keys named like `password`, `token`, `secret`, `api_key`, `authorization` are masked entirely.

---

## Security model

| Threat | Defence |
|---|---|
| Unauthorised callers | Hashed API keys, constant-time compare, per-client policy; failures are audited. |
| Agent calls a tool it should not | Allow/deny globs; denied tools look non-existent. |
| Tool poisoning (description changes after approval) | Definition pinning; changed tools are hidden and blocked; descriptions trimmed. |
| Malformed or malicious arguments | Validation against the tool's schema before anything is forwarded. |
| Runaway or abusive agent | Per-client rate limit, per-call timeout, output cap. |
| Secret leakage through tool output or logs | Output redaction; audit arguments scrubbed; child processes never inherit the gateway's environment. |
| Browser-based attacks on a local gateway | `Origin` validation, bearer auth, loopback bind by default. |
| Information leakage in errors | Generic internal errors; upstream error text is length-limited. |

These are guardrails. They do not replace least-privilege credentials on the upstream servers themselves.

---

## Project layout

```text
mcpgw/
  __main__.py   CLI: serve, new-key
  config.py     load and validate config; key generation
  server.py     HTTP front door: auth, Origin check, limits, status codes
  gateway.py    core pipeline: catalogue, pinning, policy, validation, rate limit, sanitising
  upstream.py   stdio and HTTP upstream clients, handshake, timeouts, restart
  policy.py     clients, allow/deny globs, token-bucket limiter
  schema.py     the JSON Schema subset used for validation
  audit.py      JSON-lines audit writer and argument scrubbing
  jsonrpc.py    JSON-RPC helpers and error codes
  redact.py     secret patterns
examples/       demo MCP server, example config, client demo
tests/          unit, integration and end-to-end tests
```

---

## Design decisions

- **Hide, do not refuse politely.** A denied tool returns exactly the error an unknown tool returns, so a caller cannot probe what exists.
- **Validate at the edge.** Schema checks happen in the gateway so a misbehaving agent never reaches a fragile upstream.
- **Fail contained.** Timeouts, crashes and errors become `isError` results; one broken upstream never takes down the catalogue.
- **Standard library only.** No dependency to audit or patch.
- **Tools only.** Resources, prompts and sampling are deliberately out of scope for a policy point focused on actions.

---

## Testing

```bash
python3 -m unittest discover -s tests -t .
```

44 tests covering: the schema validator (every violation type, depth limits, ignored keywords); API-key auth, glob precedence and rate-limiter refill; audit scrubbing and file format; pin persistence; the full protocol; a **real subprocess upstream** (success, crash and restart, never-answering server, child environment isolation); a **real HTTP upstream** (JSON and SSE replies, headers, sessions); per-client tool visibility; denied and unknown looking identical; timeouts, output caps and redaction; and end-to-end HTTP sessions including `401/403/413/415`.

---

## Honest limits

- **No TLS.** Run on loopback or behind a TLS-terminating proxy; the CLI warns if you bind elsewhere.
- **Timeouts bound the gateway's wait, not the upstream's work.** A stdio server handles one request at a time, so a stuck tool can delay the next call to the same server. A cancellation notice is sent; the server decides whether to honour it.
- Tools only: no resources, prompts, sampling or server-initiated streams. No batching (removed from the protocol), no OAuth.
- Rate limits and (by default) pins live in memory; run one gateway process per config.
- Tested against the bundled demo server and fake HTTP upstreams, not against third-party MCP servers.

## Related projects

[ai-assistant-platform](https://github.com/akshaydhawan85/ai-assistant-platform) uses this gateway in front of code and document search, with [agent-harness](https://github.com/akshaydhawan85/agent-harness) as the client. See also [repo-ai-assistant](https://github.com/akshaydhawan85/repo-ai-assistant) and [multimodal-rag](https://github.com/akshaydhawan85/multimodal-rag).

MIT licensed.
