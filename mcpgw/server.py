"""HTTP front door (MCP "Streamable HTTP", JSON replies): POST /mcp with a bearer API key.

Follows the transport guidance: validates the Origin header (DNS-rebinding defence), answers notifications with 202,
and returns JSON-RPC errors for bad requests. Also GET /health (no auth, no details).
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import jsonrpc as rpc
from .gateway import Gateway

MAX_BODY = 1024 * 1024


def make_server(gateway: Gateway, host="127.0.0.1", port=8080, allowed_origins=None):
    origins = set(allowed_origins or [])

    class Handler(BaseHTTPRequestHandler):
        server_version = "mcpgw"

        def _send(self, code, body=None, extra=None):
            data = b"" if body is None else json.dumps(body).encode()
            self.send_response(code)
            if data:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _origin_ok(self):
            origin = self.headers.get("Origin")
            return origin is None or origin in origins

        def do_GET(self):
            if self.path == "/health":
                return self._send(200, {"status": "ok", "upstreams": len(gateway.upstreams)})
            if self.path == "/mcp":
                return self._send(405, {"error": "this server does not offer a GET stream"}, {"Allow": "POST"})
            self._send(404, {"error": "not found"})

        def do_DELETE(self):
            self._send(405, {"error": "sessions are not used"}, {"Allow": "POST"})

        def do_POST(self):
            if self.path != "/mcp":
                return self._send(404, {"error": "not found"})
            if not self._origin_ok():
                return self._send(403, {"error": "origin not allowed"})
            auth = self.headers.get("Authorization", "")
            client = gateway.policy.authenticate(auth[7:]) if auth.startswith("Bearer ") else None
            if client is None:
                gateway.audit.write(event="auth_failed", path=self.path)
                return self._send(401, {"error": "invalid or missing API key"}, {"WWW-Authenticate": 'Bearer realm="mcpgw"'})
            if "application/json" not in self.headers.get("Content-Type", ""):
                return self._send(415, rpc.error_response(None, rpc.INVALID_REQUEST, "Content-Type must be application/json"))
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if length < 0 or length > MAX_BODY:
                return self._send(413, rpc.error_response(None, rpc.INVALID_REQUEST, "request too large"))
            try:
                obj = json.loads(self.rfile.read(length) or b"")
            except ValueError:
                return self._send(400, rpc.error_response(None, rpc.PARSE_ERROR, "invalid JSON"))
            if isinstance(obj, list):                                  # batching was removed from the protocol
                return self._send(400, rpc.error_response(None, rpc.INVALID_REQUEST, "batch requests are not supported"))
            if isinstance(obj, dict) and "method" not in obj and ("result" in obj or "error" in obj):
                return self._send(202)                                 # a client reply to a server request: ignore
            resp = gateway.handle(obj, client)
            self._send(202) if resp is None else self._send(200, resp)

        def log_message(self, *a):
            pass

    return ThreadingHTTPServer((host, port), Handler)
