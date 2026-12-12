"""Central secret registry, recursive scrubber, and logging filter.

Ensures inline YAML API keys, env-resolved keys, sensitive headers, and
ephemeral relay tokens never leak into frozen configs, wire logs, attempt
manifests, results.jsonl, or terminal logs.
"""

from __future__ import annotations

import logging
import re
import threading
from collections.abc import Iterable
from typing import Any

REDACTED = "***REDACTED***"

_SENSITIVE_KEY_RE = re.compile(
    r"(^|[_-])(api[_-]?keys?|token|secrets?|passwords?|passwd|authorization|x[_-]api[_-]key|auth[_-]?token)$",
    re.IGNORECASE,
)

# Defense-in-depth patterns for secrets embedded inside arbitrary strings.
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]{8,}", re.IGNORECASE)
_HEADER_KEY_RE = re.compile(
    r"((?:x-api-key|authorization|api-key)\s*[:=]\s*['\"]?)(?!\*\*\*REDACTED\*\*\*)([^\s,'\"};]{6,})",
    re.IGNORECASE,
)
_URL_USERINFO_RE = re.compile(r"(https?://[^/\s:@]+:)([^/\s@]+)(@)")
_SK_TOKEN_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_\-]{12,}|cb-relay-[A-Za-z0-9_\-]{12,})\b")


def is_sensitive_key(key: str) -> bool:
    """Return True if a dict/header key name likely holds a credential."""
    return bool(_SENSITIVE_KEY_RE.search(key.strip()))


class SecretRegistry:
    """Thread-safe registry of runtime secret values to scrub from text & objects."""

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        self._lock = threading.Lock()
        self._secrets: set[str] = set()
        self.register_many(secrets)

    def register(self, value: str | None) -> None:
        if not value or not isinstance(value, str):
            return
        cleaned = value.strip()
        # Avoid replacing very short strings like "test" or "none".
        if len(cleaned) < 6:
            return
        with self._lock:
            self._secrets.add(cleaned)

    def register_many(self, values: Iterable[str | None]) -> None:
        for v in values:
            self.register(v)

    def snapshot(self) -> list[str]:
        with self._lock:
            # Longest-first replacement prevents partial leaks when one secret is a substring of another.
            return sorted(self._secrets, key=len, reverse=True)

    def scrub_text(self, text: str) -> str:
        if not text:
            return text
        out = text
        for secret in self.snapshot():
            if secret in out:
                out = out.replace(secret, REDACTED)
        out = _BEARER_RE.sub(rf"\1{REDACTED}", out)
        out = _HEADER_KEY_RE.sub(rf"\1{REDACTED}", out)
        out = _URL_USERINFO_RE.sub(rf"\1{REDACTED}\3", out)
        out = _SK_TOKEN_RE.sub(REDACTED, out)
        return out

    def scrub_obj(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.scrub_text(obj)
        if isinstance(obj, dict):
            result: dict[Any, Any] = {}
            for k, v in obj.items():
                key_str = str(k)
                if is_sensitive_key(key_str) and isinstance(v, str) and v:
                    result[k] = REDACTED
                else:
                    result[k] = self.scrub_obj(v)
            return result
        if isinstance(obj, list):
            return [self.scrub_obj(item) for item in obj]
        if isinstance(obj, tuple):
            return tuple(self.scrub_obj(item) for item in obj)
        return obj


class RedactingLogFilter(logging.Filter):
    """Logging filter that scrubs registered secrets from log messages."""

    def __init__(self, registry: SecretRegistry) -> None:
        super().__init__()
        self._registry = registry

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = self._registry.scrub_text(record.msg)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {
                    k: self._registry.scrub_text(v) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
            elif isinstance(record.args, tuple):
                record.args = tuple(
                    self._registry.scrub_text(a) if isinstance(a, str) else a for a in record.args
                )
        return True
