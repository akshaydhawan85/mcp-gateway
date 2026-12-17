"""Load and validate the gateway configuration (JSON)."""
import json
import os
import secrets
import hashlib

from .audit import AuditLog
from .gateway import Gateway, Pins
from .policy import Policy
from .upstream import HttpUpstream, StdioUpstream


def build_gateway(cfg: dict, base_dir: str = ".") -> Gateway:
    upstreams = {}
    for name, u in (cfg.get("upstreams") or {}).items():
        if "command" in u and "url" in u:
            raise ValueError(f"upstream '{name}': use either command or url, not both")
        timeout = float(u.get("timeout", 30))
        if "command" in u:
            upstreams[name] = StdioUpstream(name, u["command"], u.get("env"), os.path.join(base_dir, u["cwd"]) if u.get("cwd") else base_dir, timeout)
        elif "url" in u:
            upstreams[name] = HttpUpstream(name, u["url"], u.get("headers"), timeout)
        else:
            raise ValueError(f"upstream '{name}': needs a command or a url")
    if not upstreams:
        raise ValueError("config has no upstreams")
    if not cfg.get("clients"):
        raise ValueError("config has no clients: add at least one API-key client")
    lim = cfg.get("limits", {})
    audit_path = cfg.get("audit_log")
    pins = Pins(os.path.join(base_dir, cfg["pins_file"])) if cfg.get("pins_file") else (Pins() if cfg.get("pin_tools", True) else None)
    return Gateway(upstreams, Policy(cfg["clients"]), AuditLog(os.path.join(base_dir, audit_path) if audit_path else None), pins=pins,
                   max_output_bytes=int(lim.get("max_output_bytes", 100_000)), tool_ttl=float(lim.get("tool_list_ttl_seconds", 30)),
                   redact_output=bool(lim.get("redact_output", True)), call_timeout=float(lim["call_timeout_seconds"]) if "call_timeout_seconds" in lim else None)


def load(path: str) -> Gateway:
    with open(path, encoding="utf-8") as f:
        return build_gateway(json.load(f), os.path.dirname(os.path.abspath(path)))


def new_key():
    key = "mcpgw_" + secrets.token_urlsafe(32)
    return key, hashlib.sha256(key.encode()).hexdigest()
