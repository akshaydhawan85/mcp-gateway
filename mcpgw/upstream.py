"""Connections to the MCP servers behind the gateway: a local subprocess (stdio) or a remote HTTP endpoint.

Both speak JSON-RPC 2.0, perform the MCP `initialize` handshake lazily, enforce a per-request timeout, and turn every
failure into UpstreamError / UpstreamTimeout so the gateway never hangs or leaks a stack trace.
"""
import json
import os
import re
import subprocess
import threading
import urllib.error
import urllib.request

PROTOCOL_VERSION = "2025-06-18"
CLIENT_INFO = {"name": "mcpgw", "version": "0.1.0"}
MAX_LINE = 4 * 1024 * 1024


class UpstreamError(RuntimeError):
    pass


class UpstreamTimeout(UpstreamError):
    pass


def expand_env(value: str, env=None) -> str:
    """Replace ${NAME} with the gateway's own environment value; a missing variable is an error, never an empty string."""
    env = os.environ if env is None else env

    def sub(m):
        if m.group(1) not in env:
            raise UpstreamError(f"environment variable {m.group(1)} is not set")
        return env[m.group(1)]
    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", sub, value)


class Upstream:
    name = ""
    timeout = 30.0

    def request(self, method, params=None, timeout=None):
        raise NotImplementedError

    def notify(self, method, params=None):
        raise NotImplementedError

    def close(self):
        pass

    def list_tools(self):
        tools, cursor = [], None
        for _ in range(50):                                      # bounded paging
            result = self.request("tools/list", {"cursor": cursor} if cursor else {})
            tools += [t for t in result.get("tools", []) if isinstance(t, dict) and isinstance(t.get("name"), str)]
            cursor = result.get("nextCursor")
            if not cursor:
                return tools
        raise UpstreamError("tools/list paging did not terminate")

    def _handshake(self):
        self.request("initialize", {"protocolVersion": PROTOCOL_VERSION, "capabilities": {}, "clientInfo": CLIENT_INFO})
        self.notify("notifications/initialized")


class StdioUpstream(Upstream):
    def __init__(self, name, command, env=None, cwd=None, timeout=30.0):
        if not command or not isinstance(command, list):
            raise ValueError(f"upstream '{name}': command must be a non-empty list")
        self.name, self.command, self.cwd, self.timeout = name, [str(c) for c in command], cwd, float(timeout)
        # The child gets only PATH plus what the operator configured: gateway secrets are never inherited.
        self.env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        self.env.update({k: expand_env(str(v)) for k, v in (env or {}).items()})
        self._proc, self._next_id, self._pending = None, 0, {}
        self._lock, self._wlock, self._hlock = threading.Lock(), threading.Lock(), threading.Lock()
        self._handshaken = False

    # -- process management
    def _ensure(self):
        with self._lock:
            if self._proc and self._proc.poll() is None:
                return
            self._fail_pending("upstream restarted")
            try:
                self._proc = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                              stderr=subprocess.DEVNULL, env=self.env, cwd=self.cwd, close_fds=True)
            except OSError as exc:
                raise UpstreamError(f"cannot start upstream '{self.name}': {exc.strerror or exc}") from None
            threading.Thread(target=self._read_loop, args=(self._proc,), daemon=True).start()
            self._handshaken = False

    def _fail_pending(self, why):
        for slot in list(self._pending.values()):
            slot["error"] = why
            slot["event"].set()
        self._pending.clear()

    def _read_loop(self, proc):
        try:
            for raw in iter(lambda: proc.stdout.readline(MAX_LINE), b""):
                try:
                    msg = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(msg, dict):
                    continue
                if "method" in msg and "id" in msg:               # a request from the server: we offer no capabilities
                    self._write({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": "not supported"}})
                elif "id" in msg and ("result" in msg or "error" in msg):
                    slot = self._pending.pop(msg["id"], None)
                    if slot:
                        slot["msg"] = msg
                        slot["event"].set()
        finally:
            with self._lock:
                if self._proc is proc:
                    self._fail_pending("upstream exited")

    def _write(self, obj):
        data = (json.dumps(obj) + "\n").encode()
        try:
            with self._wlock:
                self._proc.stdin.write(data)
                self._proc.stdin.flush()
        except (OSError, ValueError, AttributeError):
            raise UpstreamError(f"upstream '{self.name}' is not accepting input") from None

    # -- API
    def request(self, method, params=None, timeout=None):
        self._ensure()
        if method != "initialize":
            with self._hlock:                       # later callers wait until the handshake has finished
                if not self._handshaken:
                    self._handshake()
                    self._handshaken = True
        with self._lock:
            self._next_id += 1
            rid = self._next_id
            slot = {"event": threading.Event()}
            self._pending[rid] = slot
        self._write({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        if not slot["event"].wait(timeout or self.timeout):
            self._pending.pop(rid, None)
            try:
                self._write({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": rid, "reason": "timeout"}})
            except UpstreamError:
                pass
            raise UpstreamTimeout(f"upstream '{self.name}' did not answer {method} in {timeout or self.timeout:g}s")
        if "error" in slot and "msg" not in slot:
            raise UpstreamError(f"upstream '{self.name}': {slot['error']}")
        msg = slot["msg"]
        if "error" in msg:
            e = msg["error"] if isinstance(msg["error"], dict) else {}
            raise UpstreamError(f"upstream '{self.name}' error {e.get('code')}: {str(e.get('message'))[:200]}")
        return msg.get("result") if isinstance(msg.get("result"), dict) else {}

    def notify(self, method, params=None):
        self._write({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def close(self):
        with self._lock:
            proc, self._proc = self._proc, None
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        if proc:
            for f in (proc.stdin, proc.stdout):
                try:
                    f.close()
                except OSError:
                    pass


class HttpUpstream(Upstream):
    """Remote MCP server over Streamable HTTP (JSON or a single SSE reply per POST)."""

    def __init__(self, name, url, headers=None, timeout=30.0):
        if not re.match(r"^https?://", url or ""):
            raise ValueError(f"upstream '{name}': url must start with http:// or https://")
        self.name, self.url, self.timeout = name, url, float(timeout)
        self.headers = {k: expand_env(str(v)) for k, v in (headers or {}).items()}
        self._session, self._next_id, self._ready = None, 0, False
        self._lock, self._hlock = threading.Lock(), threading.Lock()

    def _post(self, body, timeout, expect_reply):
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                   "MCP-Protocol-Version": PROTOCOL_VERSION, **self.headers}
        if self._session:
            headers["Mcp-Session-Id"] = self._session
        req = urllib.request.Request(self.url, data=json.dumps(body).encode(), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                self._session = resp.headers.get("Mcp-Session-Id") or self._session
                raw = resp.read(MAX_LINE + 1)
                ctype = resp.headers.get("Content-Type", "")
        except urllib.error.HTTPError as exc:
            raise UpstreamError(f"upstream '{self.name}' returned HTTP {exc.code}") from None
        except TimeoutError:
            raise UpstreamTimeout(f"upstream '{self.name}' timed out after {timeout:g}s") from None
        except (urllib.error.URLError, OSError) as exc:
            if "timed out" in str(exc):
                raise UpstreamTimeout(f"upstream '{self.name}' timed out after {timeout:g}s") from None
            raise UpstreamError(f"upstream '{self.name}' unreachable") from None
        if not expect_reply:
            return None
        if len(raw) > MAX_LINE:
            raise UpstreamError(f"upstream '{self.name}' reply too large")
        text = raw.decode("utf-8", errors="replace")
        if "text/event-stream" in ctype:
            for line in text.splitlines():
                if line.startswith("data:"):
                    try:
                        msg = json.loads(line[5:])
                    except ValueError:
                        continue
                    if isinstance(msg, dict) and msg.get("id") == body["id"]:
                        return msg
            raise UpstreamError(f"upstream '{self.name}' sent no reply")
        try:
            return json.loads(text)
        except ValueError:
            raise UpstreamError(f"upstream '{self.name}' sent invalid JSON") from None

    def request(self, method, params=None, timeout=None):
        if method != "initialize":
            with self._hlock:
                if not self._ready:
                    self._handshake()
                    self._ready = True
        with self._lock:
            self._next_id += 1
            rid = self._next_id
        msg = self._post({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}, timeout or self.timeout, True)
        if not isinstance(msg, dict):
            raise UpstreamError(f"upstream '{self.name}' sent an invalid reply")
        if "error" in msg:
            e = msg["error"] if isinstance(msg["error"], dict) else {}
            raise UpstreamError(f"upstream '{self.name}' error {e.get('code')}: {str(e.get('message'))[:200]}")
        return msg.get("result") if isinstance(msg.get("result"), dict) else {}

    def notify(self, method, params=None):
        self._post({"jsonrpc": "2.0", "method": method, "params": params or {}}, self.timeout, False)
