"""Redact secrets from source text before it is stored, shown, or sent to a model.

Redaction replaces text inside a line, so line numbers (and therefore citations) never shift.
"""
import re

_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[REDACTED PRIVATE KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED AWS KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED GITHUB TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED API KEY]"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED SLACK TOKEN]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED JWT]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*"), "Bearer [REDACTED]"),
    (re.compile(r"(?i)((?:api[_-]?key|secret|token|passwd|password|private[_-]?key|access[_-]?key)\w*\s*[:=]\s*)(['\"]?)[^\s'\"#,;]{8,}\2"),
     r"\1\2[REDACTED]\2"),
]
SECRET_FILE_NAMES = {".env", "id_rsa", "id_ed25519", "credentials", ".npmrc", ".pypirc", ".netrc"}
SECRET_FILE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore")


def is_secret_file(name: str) -> bool:
    n = name.lower()
    return n in SECRET_FILE_NAMES or n.startswith(".env") or n.endswith(SECRET_FILE_SUFFIXES)


def redact(text: str) -> tuple[str, int]:
    """Return (redacted text, number of replacements)."""
    total = 0
    for pat, repl in _PATTERNS:
        def sub(m, repl=repl):
            nonlocal total
            total += 1
            out = m.expand(repl) if "\\" in repl else repl
            # keep the original line count for multi-line matches (private keys)
            return out + "\n" * m.group(0).count("\n")
        text = pat.sub(sub, text)
    return text, total
