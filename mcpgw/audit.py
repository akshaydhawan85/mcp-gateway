"""Append-only JSON Lines audit log. Arguments are redacted and truncated before they are written."""
import json
import threading
import time

from .redact import redact

SENSITIVE_KEYS = ("password", "passwd", "secret", "token", "api_key", "apikey", "authorization", "credential", "private_key")
MAX_VALUE = 500


def scrub(value, depth=0):
    if depth > 6:
        return "[truncated]"
    if isinstance(value, dict):
        return {k: ("[REDACTED]" if any(s in str(k).lower() for s in SENSITIVE_KEYS) else scrub(v, depth + 1))
                for k, v in list(value.items())[:50]}
    if isinstance(value, list):
        return [scrub(v, depth + 1) for v in value[:50]]
    if isinstance(value, str):
        text, _ = redact(value)
        return text if len(text) <= MAX_VALUE else text[:MAX_VALUE] + f"…[{len(text) - MAX_VALUE} more chars]"
    return value


class AuditLog:
    def __init__(self, path=None, clock=time.time):
        self.path, self.clock, self.lock, self.events = path, clock, threading.Lock(), []

    def write(self, **event):
        event = {"ts": round(self.clock(), 3), **{k: (scrub(v) if k == "args" else v) for k, v in event.items()}}
        line = json.dumps(event, default=str)
        with self.lock:
            self.events.append(event)
            del self.events[:-500]                    # keep a short in-memory tail for tests and /health
            if self.path:
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
