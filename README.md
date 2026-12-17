# MCP Gateway

One endpoint in front of many [Model Context Protocol](https://modelcontextprotocol.io) servers, with the controls you want before an AI agent is allowed to call real tools: **who** can call **what**, **how often**, **with which arguments**, and a record of everything that happened.

Pure Python standard library. Built from the public MCP specification (JSON-RPC 2.0, `initialize`, `tools/list`, `tools/call`, Streamable HTTP). No proprietary code or design.

```
python3 -m mcpgw new-key                       # prints an API key once, plus the SHA-256 to put in the config
cp examples/config.example.json config.json    # fill in the two key_sha256 values
python3 -m mcpgw serve config.json             # http://127.0.0.1:8080/mcp
python3 examples/client_demo.py http://127.0.0.1:8080/mcp <API key>
python3 -m unittest discover -s tests -t .
```

```
 MCP client ──Bearer key──►  mcpgw  ──stdio──► local MCP server (subprocess)
 (agent, IDE)               │ policy · pinning · schema check          ──HTTP───► remote MCP server
                            │ rate limit · timeout · redaction · audit
```

Tools from every upstream appear as one catalogue, namespaced `<server>__<tool>` (for example `demo__add`).

## What it enforces on every `tools/call`

| Step | Behaviour |
|---|---|
| Authenticate | API keys are stored only as SHA-256 hashes and compared in constant time. Browser `Origin` headers are rejected unless allow-listed (DNS-rebinding defence from the spec). |
| Authorise | Per client `allow` / `deny` glob lists; deny wins. A denied tool is indistinguishable from one that doesn't exist, so the catalogue doesn't leak. `tools/list` is filtered per client. |
| Pin | Tool definitions are pinned on first sight. If an upstream later changes a tool's description or schema (a "rug pull" or tool-poisoning attempt), the tool is hidden and calls are refused until you clear the pin. Descriptions are trimmed to 1,000 characters. |
| Validate | Arguments are checked against the tool's own `inputSchema` (types, required, enums, bounds, `additionalProperties: false`, nesting). `pattern` and `$ref` are deliberately ignored. |
| Rate-limit | Token bucket per client (`rate_per_minute`); the error carries `retryAfterSeconds`. |
| Time out | A per-call deadline; a slow tool becomes an `isError` result instead of a hung agent. |
| Sanitise output | Secrets in text results are redacted, and output is capped (default 100 KB). |
| Audit | One JSON line per call: client, tool, outcome, duration, redacted and truncated arguments. Sensitive argument names (`password`, `token`, …) are always masked. |

Other details: stdio upstreams get **only** `PATH` plus the environment you list (never the gateway's own secrets), `${VAR}` references in config fail loudly when unset, one dead upstream doesn't break the others, crashed subprocesses are restarted and re-initialised, and internal errors never reach the client.

## Configuration

`examples/config.example.json`:

```json
{
  "upstreams": {
    "demo":   { "command": ["python3", "examples/servers/demo_server.py"], "timeout": 10 },
    "remote": { "url": "https://example.com/mcp", "headers": { "Authorization": "Bearer ${REMOTE_TOKEN}" } }
  },
  "clients": {
    "reader": { "key_sha256": "…", "allow": ["demo__echo", "demo__add"], "rate_per_minute": 30 },
    "writer": { "key_sha256": "…", "allow": ["demo__*"], "deny": ["demo__delete_*"] }
  },
  "limits": { "max_output_bytes": 100000, "call_timeout_seconds": 5, "redact_output": true },
  "pin_tools": true,
  "pins_file": "pins.json",
  "audit_log": "audit.jsonl"
}
```

Environment: `HOST` (default `127.0.0.1`), `PORT` (default `8080`), `MCPGW_ALLOWED_ORIGINS` (comma-separated). Docker: `docker build -t mcpgw .` and mount a config at `/app/config.json`.

## Honest limits

- **No TLS.** Run it on loopback or behind a TLS-terminating proxy; it warns if you bind elsewhere.
- **Timeouts bound the gateway's wait, not the upstream's work.** A stdio server handles one request at a time, so a stuck tool can delay the next call to the same server. A cancellation notice is sent, but the server decides whether to honour it.
- Tools only: no resources, prompts, sampling or server-initiated streams. No batching (removed from the protocol), no OAuth.
- Rate limits and pins live in memory (pins can be persisted with `pins_file`); run one gateway process per config.
- Redaction and schema validation are guardrails, not a substitute for least-privilege credentials on the upstream servers.

MIT licensed.
