"""Linux auditd EXECVE collector – catches short-lived processes that 5-second polling misses.

How it works
------------
auditd logs one *event* as several records sharing the same ``audit(<epoch>:<serial>)`` id:
``SYSCALL`` (pid/ppid/uid/comm/exe) + ``EXECVE`` (the arguments) + ``PROCTITLE`` ...
Records are grouped by that id, so every process_exec event carries both the real executable
and the full argument vector. Arguments containing spaces/quotes are hex-encoded by auditd in
raw mode; they are decoded here (otherwise ``bash -c 'curl x | bash'`` would be invisible).

auditd only logs execve if a rule enables it (see deploy/audit-holo.rules). Without it this
collector is a no-op and ``holo doctor`` explains why.
"""
from __future__ import annotations

import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from guardian.models import SecurityEvent
from guardian.platform_utils import which

LAST_STATUS = {"source": None, "detail": "not collected yet"}
CURSOR_KEY = "auditd:execve_cursor"  # "<epoch>:<serial>" of the newest record already consumed

_HEADER = re.compile(r"msg=audit\((\d+(?:\.\d+)?):(\d+)\)")
_TYPE = re.compile(r"\btype=(\w+)")
_ARG = re.compile(r'\ba(\d+)=("(?:\\.|[^"\\])*"|[0-9A-Fa-f]+)(?=\s|$)')
_QUOTED = re.compile(r'\b(%s)=("(?:\\.|[^"\\])*"|[0-9A-Fa-f]+|\(null\))')


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _unquote(v: str) -> str:
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        return v[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return v


def decode_value(v: str) -> str:
    """auditd encodes values with spaces/control chars as an even-length hex string (no quotes)."""
    if v.startswith('"'):
        return _unquote(v)
    if v == "(null)":
        return ""
    if re.fullmatch(r"(?:[0-9A-Fa-f]{2})+", v):
        try:
            return bytes.fromhex(v).decode("utf-8", "replace").replace("\x00", " ")
        except ValueError:
            return v
    return v


def _field(line: str, name: str, hexdecode: bool = True) -> str | None:
    """Extract name=value. Numeric fields must NOT be hex-decoded ("9999" is also valid hex)."""
    m = re.search(rf'\b{name}=("(?:\\.|[^"\\])*"|\S+)', line)
    if not m:
        return None
    return decode_value(m.group(1)) if hexdecode else _unquote(m.group(1))


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def parse_records(lines) -> list[dict]:
    """Group raw audit lines into events keyed by (epoch, serial)."""
    groups: dict[tuple[float, int], dict] = {}
    order: list[tuple[float, int]] = []
    for line in lines:
        h = _HEADER.search(line)
        t = _TYPE.search(line)
        if not h or not t:
            continue
        key = (float(h.group(1)), int(h.group(2)))
        if key not in groups:
            groups[key] = {"epoch": key[0], "serial": key[1]}
            order.append(key)
        g = groups[key]
        rtype = t.group(1)
        if rtype == "SYSCALL":
            g.update(pid=_int(_field(line, "pid", False)), ppid=_int(_field(line, "ppid", False)), uid=_int(_field(line, "uid", False)),
                     auid=_int(_field(line, "auid", False)), comm=_field(line, "comm"), exe=_field(line, "exe"),
                     success=_field(line, "success", False))
        elif rtype == "EXECVE":
            args = {int(m.group(1)): decode_value(m.group(2)) for m in _ARG.finditer(line)}
            if args:
                g["cmdline"] = [args[i] for i in sorted(args)]
        elif rtype == "PROCTITLE" and "cmdline" not in g:
            pt = _field(line, "proctitle")
            if pt:
                g["proctitle"] = pt.replace("\x00", " ")
        elif rtype == "CWD":
            g["cwd"] = _field(line, "cwd")
    return [groups[k] for k in order if groups[k].get("cmdline") or groups[k].get("proctitle")]


def _to_event(g: dict, raw_hint: str = "") -> SecurityEvent:
    cmdline = g.get("cmdline") or (g.get("proctitle") or "").split()
    exe = g.get("exe") or (cmdline[0] if cmdline else "")
    name = g.get("comm") or Path(exe).name
    data = {"pid": g.get("pid"), "ppid": g.get("ppid"), "uid": g.get("uid"), "auid": g.get("auid"),
            "username": "root" if g.get("uid") == 0 else None, "name": name, "exe": exe, "cmdline": cmdline,
            "cwd": g.get("cwd"), "audit_id": f"{g['epoch']:.3f}:{g['serial']}", "source": "auditd",
            "raw": raw_hint[:200]}
    return SecurityEvent(source="auditd", event_type="process_exec", data=data,
                         summary=f"Audit EXECVE: {' '.join(cmdline[:6])[:120]}")


def _after_cursor(g: dict, cursor: str | None) -> bool:
    if not cursor:
        return True
    try:
        c_epoch, c_serial = cursor.split(":")
        return (g["epoch"], g["serial"]) > (float(c_epoch), int(c_serial))
    except ValueError:
        return True


def _collect_ausearch(memory, max_events: int = 500) -> list[SecurityEvent]:
    cursor = memory.get_kv(CURSOR_KEY) if memory else None
    # `-ts` date formats are locale dependent, so only the locale-free keywords are used:
    # "recent" (last 10 min) covers a running agent; after downtime fall back to "today".
    # The exact (epoch, serial) cursor filter below removes any overlap.
    age = (datetime.now().timestamp() - float(cursor.split(":")[0])) if cursor else 0
    ts = ["-ts", "today" if age > 540 else "recent"]
    try:
        p = subprocess.run(["ausearch", "--raw", "-m", "SYSCALL,EXECVE,CWD,PROCTITLE", "-sc", "execve", *ts],
                           capture_output=True, text=True, timeout=15, check=False, errors="replace")
    except (OSError, subprocess.SubprocessError) as exc:
        raise OSError(str(exc)) from exc
    if p.returncode not in (0, 1):  # 1 == no matches
        raise OSError((p.stderr or p.stdout or "ausearch failed").strip()[:200])
    groups = parse_records((p.stdout or "").splitlines())
    fresh = [g for g in groups if _after_cursor(g, cursor)]
    fresh.sort(key=lambda g: (g["epoch"], g["serial"]))
    newest = fresh[-1] if fresh else None
    if memory and newest:
        memory.set_kv(CURSOR_KEY, f"{newest['epoch']:.3f}:{newest['serial']}")
    if cursor is None:
        # First run only establishes the cursor: no flood of historical process executions.
        if memory and not newest:
            memory.set_kv(CURSOR_KEY, f"{datetime.now().timestamp():.3f}:0")
        return []
    return [_to_event(g) for g in fresh[:max_events]]


def _collect_log_file(memory, path: Path, max_bytes: int = 512 * 1024) -> list[SecurityEvent]:
    st = path.stat()
    collector = f"auditd:{path}"
    previous = memory.get_offset(collector) if memory else None
    old_inode = int(previous[0]) if previous and previous[0] is not None else None
    old_offset = int(previous[1]) if previous else 0
    first_run = previous is None
    if old_inode != int(st.st_ino) or old_offset > st.st_size:
        old_offset = max(0, st.st_size - max_bytes) if first_run else 0
    if old_offset == st.st_size:
        if memory:
            memory.set_offset(collector, int(st.st_ino), old_offset, _now())
        return []
    with path.open("rb") as f:
        f.seek(old_offset)
        raw = f.read(max_bytes)
    cut = raw.rfind(b"\n")
    if cut == -1:
        return []
    raw = raw[: cut + 1]
    if memory:
        memory.set_offset(collector, int(st.st_ino), old_offset + cut + 1, _now())
    if first_run:
        return []  # establish the offset only; do not replay history
    return [_to_event(g) for g in parse_records(raw.decode(errors="replace").splitlines())]


def collect_audit_events(memory=None) -> list[SecurityEvent]:
    """Collect new EXECVE events from auditd. No-op when audit is unavailable."""
    if os.name == "nt":
        LAST_STATUS.update(source=None, detail="auditd is Linux-only (Windows: see winevents/Sysmon)")
        return []
    if not Path("/proc").exists() and not which("ausearch"):
        LAST_STATUS.update(source=None, detail="auditd is Linux-only")
        return []
    last_error = None
    if which("ausearch"):
        try:
            events = _collect_ausearch(memory)
            LAST_STATUS.update(source="ausearch", detail="ok")
            return events
        except OSError as exc:
            last_error = str(exc)
    for candidate in ("/var/log/audit/audit.log", "/var/log/audit.log"):
        p = Path(candidate)
        if not p.is_file():
            continue
        try:
            events = _collect_log_file(memory, p)
            LAST_STATUS.update(source=str(p), detail="ok")
            return events
        except (PermissionError, OSError) as exc:
            last_error = f"{p}: {exc}"
    LAST_STATUS.update(
        source=None,
        detail=last_error or "auditd not available (install auditd and load deploy/audit-holo.rules "
                             "to detect short-lived processes)")
    return []
