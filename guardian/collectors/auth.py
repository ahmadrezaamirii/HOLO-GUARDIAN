"""Incremental Linux authentication collector.

Reads /var/log/auth.log (or secure/messages) with rotation-safe offsets and only consumes
COMPLETE lines. If no readable log file exists (modern systemd-only distros) it falls back to
journald with a persisted cursor.
"""
from __future__ import annotations

import subprocess
from datetime import datetime, timezone
from pathlib import Path

from guardian.models import SecurityEvent
from guardian.platform_utils import os_name

LOG_CANDIDATES = ["/var/log/auth.log", "/var/log/secure", "/var/log/messages"]
KEYWORDS = ("failed password", "authentication failure", "invalid user", "accepted password",
            "accepted publickey", "session opened", "session closed", "sudo:")
JOURNAL_KEY = "auth:journal_cursor"
LAST_STATUS = {"source": None, "detail": "not collected yet"}  # surfaced by `holo doctor`


def _timestamp():
    return datetime.now(timezone.utc).isoformat()


def _events_from_text(text: str, path: str) -> list[SecurityEvent]:
    events = []
    for line in text.splitlines():
        line = line.strip()
        lower = line.lower()
        if line and any(k in lower for k in KEYWORDS):
            events.append(SecurityEvent(source="auth_log", event_type="auth_log_line",
                                        data={"path": path, "line": line}, summary="Authentication log activity"))
    return events


def _collect_file(p: Path, memory, max_bytes: int):
    st = p.stat()
    collector = f"auth:{p}"
    previous = memory.get_offset(collector) if memory else None
    old_inode = int(previous[0]) if previous and previous[0] is not None else None
    old_offset = int(previous[1]) if previous else 0
    if old_inode != int(st.st_ino) or old_offset > st.st_size:
        # first run / rotation / truncation: start from the bounded tail of the (new) file
        old_offset = max(0, st.st_size - max_bytes)
    if old_offset == st.st_size:
        if memory:
            memory.set_offset(collector, int(st.st_ino), old_offset, _timestamp())
        return []
    with p.open("rb") as f:
        f.seek(old_offset)
        raw = f.read(max_bytes)
    # Consume only up to the last newline so a line split across two reads is never parsed as two
    # bogus fragments. A single line longer than max_bytes is consumed whole to avoid stalling.
    cut = raw.rfind(b"\n")
    if cut == -1:
        cut = len(raw) - 1 if len(raw) >= max_bytes else -1
    if cut == -1:
        return []  # incomplete last line: wait for the writer to finish it
    raw = raw[: cut + 1]
    if old_offset > 0 and old_inode != int(st.st_ino):
        nl = raw.find(b"\n")  # first run started mid-line: drop the partial first line
        raw = raw[nl + 1:] if nl != -1 else b""
    if memory:
        memory.set_offset(collector, int(st.st_ino), old_offset + cut + 1, _timestamp())
    return _events_from_text(raw.decode(errors="replace"), str(p))


def _collect_journal(memory, max_lines: int = 2000):
    cmd = ["journalctl", "-q", "--no-pager", "-o", "short-iso", "--show-cursor", "-n", str(max_lines),
           "_COMM=sshd", "+", "_COMM=sudo", "+", "_COMM=su", "+", "SYSLOG_IDENTIFIER=sshd", "+", "SYSLOG_IDENTIFIER=sudo"]
    cursor = memory.get_kv(JOURNAL_KEY) if memory else None
    if cursor:
        cmd = ["journalctl", "-q", "--no-pager", "-o", "short-iso", "--show-cursor", "--after-cursor", cursor,
               "_COMM=sshd", "+", "_COMM=sudo", "+", "_COMM=su", "+", "SYSLOG_IDENTIFIER=sshd", "+", "SYSLOG_IDENTIFIER=sudo"]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
    if p.returncode != 0:
        raise OSError((p.stderr or "journalctl failed").strip()[:200])
    new_cursor, lines = None, []
    for line in p.stdout.splitlines():
        if line.startswith("-- cursor:"):
            new_cursor = line.split(":", 1)[1].strip()
        else:
            lines.append(line)
    if memory and new_cursor:
        memory.set_kv(JOURNAL_KEY, new_cursor)
    if cursor is None:
        return []  # first run only establishes the cursor (no historical flood)
    return _events_from_text("\n".join(lines), "journald")


def collect_auth_events(memory=None, max_bytes: int = 256 * 1024) -> list[SecurityEvent]:
    """Authentication telemetry for the current OS (Linux logs/journald, macOS unified log, Windows Event Log)."""
    system = os_name()
    if system == "windows":
        from guardian.collectors import winevents
        events = winevents.collect_auth(memory)
        bad = winevents.LAST_STATUS.get("auth:" + winevents.CH_SECURITY, "ok")
        LAST_STATUS.update(source="EventLog:Security" if bad == "ok" else None,
                           detail="ok" if bad == "ok" else f"{bad} (run elevated to read the Security log)")
        return events
    if system == "darwin":
        from guardian.collectors import macoslogs
        events = macoslogs.collect_auth(memory)
        bad = macoslogs.LAST_STATUS.get("auth", "not collected yet")
        LAST_STATUS.update(source="unified-log" if bad == "ok" else None, detail=bad)
        return events
    last_error = None
    for path in LOG_CANDIDATES:
        p = Path(path)
        if not p.is_file():
            continue
        try:
            events = _collect_file(p, memory, max_bytes)
            LAST_STATUS.update(source=str(p), detail="ok")
            return events
        except (PermissionError, OSError) as exc:
            last_error = f"{p}: {exc}"  # try the next candidate / journald instead of giving up silently
    try:
        events = _collect_journal(memory)
        LAST_STATUS.update(source="journald", detail="ok")
        return events
    except (OSError, subprocess.SubprocessError, FileNotFoundError) as exc:
        LAST_STATUS.update(source=None, detail=last_error or f"no readable auth log and journald unavailable ({exc})")
        return []
