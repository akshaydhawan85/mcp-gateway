import hashlib
import os
import sys

DEMO = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples", "servers", "demo_server.py")
KEY_A, KEY_B = "key-reader-123", "key-writer-456"


def sha(k):
    return hashlib.sha256(k.encode()).hexdigest()


def clients(**over):
    c = {"reader": {"key_sha256": sha(KEY_A), "allow": ["demo__echo", "demo__add", "demo__notes_search"], "rate_per_minute": 30},
         "writer": {"key_sha256": sha(KEY_B), "allow": ["demo__*"], "deny": ["demo__delete_*"], "rate_per_minute": 60}}
    c.update(over)
    return c


def demo_command():
    return [sys.executable, DEMO]
