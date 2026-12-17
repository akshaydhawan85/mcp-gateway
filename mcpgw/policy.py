"""Who may call what: API-key clients, allow/deny globs, and a token-bucket rate limiter."""
import fnmatch
import hashlib
import hmac
import threading
import time
from dataclasses import dataclass, field


@dataclass
class Client:
    name: str
    key_sha256: str
    allow: list = field(default_factory=lambda: ["*"])
    deny: list = field(default_factory=list)
    rate_per_minute: int = 60


class Policy:
    def __init__(self, clients: dict):
        self.clients = []
        for name, c in clients.items():
            digest = str(c.get("key_sha256", "")).lower()
            if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
                raise ValueError(f"client '{name}': key_sha256 must be a 64-character hex SHA-256")
            if any(digest == c.key_sha256 for c in self.clients):
                raise ValueError(f"client '{name}': key_sha256 duplicates another client's key")
            self.clients.append(Client(name, digest, list(c.get("allow", ["*"])), list(c.get("deny", [])),
                                       int(c.get("rate_per_minute", 60))))

    def authenticate(self, token: str):
        """Return the Client for this API key, or None. Compares hashes in constant time against every client."""
        given = hashlib.sha256((token or "").encode()).hexdigest()
        found = None
        for c in self.clients:
            if hmac.compare_digest(given, c.key_sha256):
                found = c
        return found

    @staticmethod
    def allowed(client: Client, tool: str) -> bool:
        if any(fnmatch.fnmatchcase(tool, p) for p in client.deny):
            return False
        return any(fnmatch.fnmatchcase(tool, p) for p in client.allow)


class RateLimiter:
    """Token bucket per client: `rate_per_minute` tokens, refilled continuously, burst = rate."""

    def __init__(self, clock=time.monotonic):
        self.clock, self.buckets, self.lock = clock, {}, threading.Lock()

    def take(self, client: Client):
        """Return (allowed, retry_after_seconds)."""
        rate = max(client.rate_per_minute, 0)
        with self.lock:
            now = self.clock()
            tokens, last = self.buckets.get(client.name, (float(rate), now))
            tokens = min(float(rate), tokens + (now - last) * rate / 60.0)
            if tokens >= 1.0:
                self.buckets[client.name] = (tokens - 1.0, now)
                return True, 0.0
            self.buckets[client.name] = (tokens, now)
            return False, ((1.0 - tokens) * 60.0 / rate) if rate else 60.0
