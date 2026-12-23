import re
from typing import Any


SENSITIVE_KEY_PATTERN = re.compile(
    r"(secret|password|passwd|pwd|token|api[_-]?key|authorization|cookie|credential|private[_-]?key|bind[_-]?password|encrypted[_-]?url|cert[_-]?key|client[_-]?secret|access[_-]?key)",
    re.IGNORECASE,
)

BEARER_PATTERN = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)


def redact_sensitive(value: Any, _depth: int = 0) -> Any:
    """Recursively redact secrets, tokens, passwords, and credentials before logging or serializing."""
    if _depth > 8:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if SENSITIVE_KEY_PATTERN.search(key_str):
                sanitized[key_str] = "[REDACTED]"
            else:
                sanitized[key_str] = redact_sensitive(item, _depth + 1)
        return sanitized
    if isinstance(value, (list, tuple, set)):
        return [redact_sensitive(item, _depth + 1) for item in value]
    if isinstance(value, str):
        return BEARER_PATTERN.sub(r"\1[REDACTED]", value)
    return value


def is_sensitive_key(key: str) -> bool:
    return bool(SENSITIVE_KEY_PATTERN.search(key))
