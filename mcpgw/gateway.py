"""The gateway core: one MCP endpoint in front of many MCP servers.

For every tools/call it: authenticates the caller (done by the transport), checks the allow/deny policy, checks the
tool is known and its definition has not silently changed (pinning), validates the arguments against the tool's own
input schema, rate-limits, forwards with a timeout, caps and redacts the output, and writes an audit record.
"""
import hashlib
import json
import threading
import time

from . import jsonrpc as rpc
from .audit import AuditLog
from .policy import Policy, RateLimiter
from .redact import redact
from .schema import validate
from .upstream import UpstreamError, UpstreamTimeout

SUPPORTED_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"]
SEP = "__"
MAX_DESCRIPTION = 1000


def tool_fingerprint(tool: dict) -> str:
    core = {"name": tool.get("name"), "description": tool.get("description"), "inputSchema": tool.get("inputSchema")}
    return hashlib.sha256(json.dumps(core, sort_keys=True, default=str).encode()).hexdigest()


class Pins:
    """Trust-on-first-use pinning of tool definitions. A changed definition is hidden until the operator re-approves."""

    def __init__(self, path=None):
        self.path, self.lock, self.pins = path, threading.Lock(), {}
        if path:
            try:
                with open(path, encoding="utf-8") as f:
                    self.pins = {str(k): str(v) for k, v in json.load(f).items()}
            except (OSError, ValueError, AttributeError):
                self.pins = {}

    def check(self, full_name: str, fingerprint: str) -> bool:
        with self.lock:
            known = self.pins.get(full_name)
            if known is None:
                self.pins[full_name] = fingerprint
                if self.path:
                    with open(self.path, "w", encoding="utf-8") as f:
                        json.dump(self.pins, f, indent=2, sort_keys=True)
                return True
            return known == fingerprint


class Gateway:
    def __init__(self, upstreams: dict, policy: Policy, audit: AuditLog = None, limiter: RateLimiter = None, pins: Pins = None,
                 max_output_bytes=100_000, tool_ttl=30.0, redact_output=True, clock=time.monotonic, call_timeout=None):
        for name in upstreams:
            if not name or SEP in name or not all(c.isalnum() or c in "-_" for c in name):
                raise ValueError(f"upstream name '{name}' must be letters, digits, '-' or '_' and must not contain '__'")
        self.upstreams, self.policy, self.audit = upstreams, policy, audit or AuditLog()
        self.limiter, self.pins = limiter or RateLimiter(), pins
        self.max_output, self.ttl, self.redact_output, self.clock, self.call_timeout = max_output_bytes, tool_ttl, redact_output, clock, call_timeout
        self._cache, self._lock = {}, threading.Lock()                 # upstream -> (fetched_at, [tools])

    # ---- catalogue
    def _tools_of(self, name, force=False):
        with self._lock:
            hit = self._cache.get(name)
        if hit and not force and self.clock() - hit[0] < self.ttl:
            return hit[1]
        tools = self.upstreams[name].list_tools()
        with self._lock:
            self._cache[name] = (self.clock(), tools)
        return tools

    def _catalogue(self, force=False):
        """{full_name: (upstream, tool, trusted)} across all reachable upstreams."""
        out = {}
        for name in self.upstreams:
            try:
                tools = self._tools_of(name, force)
            except UpstreamError as exc:
                self.audit.write(event="upstream_unavailable", upstream=name, error=str(exc)[:200])
                continue
            for t in tools:
                full = f"{name}{SEP}{t['name']}"
                trusted = True
                if self.pins is not None and not self.pins.check(full, tool_fingerprint(t)):
                    trusted = False
                    self.audit.write(event="definition_changed", tool=full)
                out[full] = (name, t, trusted)
        return out

    # ---- protocol
    def handle(self, obj, client):
        """Handle one JSON-RPC message from an authenticated client. Returns a response dict, or None for notifications."""
        id_ = obj.get("id") if isinstance(obj, dict) else None
        try:
            id_, method, params, is_note = rpc.validate_request(obj)
            if is_note:
                return None
            if method == "initialize":
                return rpc.result_response(id_, self._initialize(params))
            if method == "ping":
                return rpc.result_response(id_, {})
            if method == "tools/list":
                return rpc.result_response(id_, self._list(client))
            if method == "tools/call":
                return rpc.result_response(id_, self._call(client, params))
            raise rpc.RpcError(rpc.METHOD_NOT_FOUND, f"method not found: {method[:80]}")
        except rpc.RpcError as e:
            return rpc.error_response(id_, e.code, e.message, e.data)
        except Exception:                                              # never leak internals to a client
            self.audit.write(event="internal_error", client=client.name)
            return rpc.error_response(id_, rpc.INTERNAL, "internal error")

    def _initialize(self, params):
        wanted = params.get("protocolVersion")
        return {"protocolVersion": wanted if wanted in SUPPORTED_VERSIONS else SUPPORTED_VERSIONS[0],
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "mcpgw", "version": "0.1.0"},
                "instructions": "Tools are namespaced as <server>__<tool>."}

    def _list(self, client):
        listed = []
        for full, (_, t, trusted) in sorted(self._catalogue().items()):
            if not trusted or not self.policy.allowed(client, full):
                continue
            desc = t.get("description")
            entry = {k: v for k, v in t.items() if k in ("title", "inputSchema", "outputSchema", "annotations")}
            entry["name"] = full
            if isinstance(desc, str):
                entry["description"] = desc if len(desc) <= MAX_DESCRIPTION else desc[:MAX_DESCRIPTION] + "…"
            entry.setdefault("inputSchema", {"type": "object"})
            listed.append(entry)
        self.audit.write(event="tools_list", client=client.name, count=len(listed))
        return {"tools": listed}

    def _call(self, client, params):
        full, args = params.get("name"), params.get("arguments", {})
        if not isinstance(full, str) or not isinstance(args, dict):
            raise rpc.RpcError(rpc.INVALID_PARAMS, "tools/call needs a string 'name' and an object 'arguments'")
        started = self.clock()

        def record(outcome, **extra):
            self.audit.write(event="tools_call", client=client.name, tool=full[:200], outcome=outcome, args=args,
                             duration_ms=round((self.clock() - started) * 1000, 1), **extra)

        # a denied tool looks exactly like a tool that does not exist
        if not self.policy.allowed(client, full):
            record("denied")
            raise rpc.RpcError(rpc.INVALID_PARAMS, f"unknown tool: {full[:100]}")
        cat = self._catalogue()
        entry = cat.get(full)
        if entry is None:
            cat = self._catalogue(force=True)
            entry = cat.get(full)
        if entry is None:
            record("unknown")
            raise rpc.RpcError(rpc.INVALID_PARAMS, f"unknown tool: {full[:100]}")
        upstream, tool, trusted = entry
        if not trusted:
            record("blocked_changed_definition")
            raise rpc.RpcError(rpc.INVALID_PARAMS, f"tool '{full[:100]}' changed its definition and is blocked until re-approved")
        problems = validate(args, tool.get("inputSchema") or {})
        if problems:
            record("invalid_arguments")
            raise rpc.RpcError(rpc.INVALID_PARAMS, "invalid arguments: " + "; ".join(problems[:5]))
        ok, retry = self.limiter.take(client)
        if not ok:
            record("rate_limited")
            raise rpc.RpcError(rpc.RATE_LIMITED, "rate limit exceeded", {"retryAfterSeconds": round(retry, 1)})
        try:
            result = self.upstreams[upstream].request("tools/call", {"name": tool["name"], "arguments": args}, self.call_timeout)
        except UpstreamTimeout as exc:
            record("timeout")
            return {"isError": True, "content": [{"type": "text", "text": f"The tool timed out. {exc}"}]}
        except UpstreamError as exc:
            record("upstream_error")
            return {"isError": True, "content": [{"type": "text", "text": f"The tool failed: {str(exc)[:200]}"}]}
        result, truncated, redactions = self._sanitize(result)
        record("error" if result.get("isError") else "ok", truncated=truncated, redactions=redactions)
        return result

    def _sanitize(self, result: dict):
        """Redact secrets in text content and cap total text size."""
        content, budget, truncated, redactions = [], self.max_output, False, 0
        for block in result.get("content", []) if isinstance(result.get("content"), list) else []:
            if isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str):
                text = block["text"]
                if self.redact_output:
                    text, n = redact(text)
                    redactions += n
                if len(text.encode()) > budget:
                    text, truncated = text.encode()[:max(budget, 0)].decode("utf-8", errors="ignore") + "\n[output truncated by gateway]", True
                budget -= len(text.encode())
                block = {**block, "text": text}
            content.append(block)
        out = {k: v for k, v in result.items() if k in ("isError", "structuredContent")}
        out["content"] = content
        return out, truncated, redactions
