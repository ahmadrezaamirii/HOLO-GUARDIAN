"""Secret scrubbing / privacy redaction shared by storage, notifiers and cloud AI."""
from __future__ import annotations

import os
import re

_SENSITIVE_KEY = re.compile(r"(?i)(password|passwd|secret|api[_-]?key|bot_token|access[_-]?key|private[_-]?key)")
_KV = re.compile(
    r"(?i)(\b(?:password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key|authorization)\b[\"']?\s*[:=]\s*)"
    r"(?:(?:bearer|basic)\s+)?[^\s,;\"']+"
)
_BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+")
_ENV_SECRET = re.compile(
    r"(?i)\b(?:PGPASSWORD|MYSQL_PWD|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|AZURE_CLIENT_SECRET|"
    r"GITHUB_TOKEN|GH_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|HOLO_AI_API_KEY|HOLO_TELEGRAM_BOT_TOKEN|"
    r"VT_API_KEY|MB_API_KEY)\s*=\s*\S+"
)
_INLINE_ASSIGN = re.compile(
    r"(?i)(\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|private[_-]?key|client[_-]?secret)\b"
    r"[\"']?\s*[=:]\s*)[^\s,;\"']+"
)
_SECRET_FLAG = re.compile(r"(?i)^--?(?:password|passwd|pass|pwd|token|secret|api[-_]?key|key|auth)$")
_PASSWORD_CLIENTS = {"mysql", "mysqldump", "mariadb", "mysqladmin", "psql", "postgres", "pg_dump", "mongo", "mongosh"}

_HOME_LINUX = re.compile(r"/home/[^/\s]+")
_HOME_MAC = re.compile(r"/Users/[^/\s]+")
_HOME_WIN = re.compile(r"(?i)([A-Z]:\\Users\\)[^\\\s]+")


def scrub_string(value: str) -> str:
    value = _KV.sub(lambda m: m.group(1) + "[REDACTED]", value)
    value = _BEARER.sub("Bearer [REDACTED]", value)
    value = _ENV_SECRET.sub(lambda m: m.group(0).split("=", 1)[0] + "=[REDACTED]", value)
    value = _INLINE_ASSIGN.sub(lambda m: m.group(1) + "[REDACTED]", value)
    return value


def _scrub_argv(items: list) -> list:
    out, hide_next = [], False
    client = os.path.basename(str(items[0])).lower() if items and isinstance(items[0], str) else ""
    for it in items:
        if hide_next:
            out.append("[REDACTED]"); hide_next = False; continue
        if isinstance(it, str):
            if _SECRET_FLAG.match(it):
                hide_next = True; out.append(it); continue
            if client in _PASSWORD_CLIENTS and it.startswith("-p") and len(it) > 2:
                out.append("-p[REDACTED]"); continue
        out.append(scrub(it))
    return out


def scrub(value, anonymize_paths: bool = False):
    """Recursively remove secrets. With anonymize_paths also hides user names in home paths."""
    if isinstance(value, dict):
        return {k: ("[REDACTED]" if isinstance(k, str) and _SENSITIVE_KEY.search(k) else scrub(v, anonymize_paths))
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        items = list(value)
        if items and all(isinstance(x, str) for x in items):
            items = _scrub_argv(items)
            return [_anon(x) if anonymize_paths else x for x in items]
        return [scrub(v, anonymize_paths) for v in items]
    if isinstance(value, str):
        v = scrub_string(value)
        return _anon(v) if anonymize_paths else v
    return value


def _anon(v: str) -> str:
    v = _HOME_LINUX.sub("/home/<USER>", v)
    v = _HOME_MAC.sub("/Users/<USER>", v)
    return _HOME_WIN.sub(lambda m: m.group(1) + "<USER>", v)


def redact(value):
    """Redaction for data leaving the machine (cloud AI, chat notifications)."""
    return scrub(value, anonymize_paths=True)
