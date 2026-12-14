"""macOS unified-log collectors (read-only, via the built-in ``log show``).

* auth      : sshd / sudo / su / authd lines -> ``auth_log_line`` (same detector as Linux)
* os alerts : XProtect / Gatekeeper (syspolicyd) / MRT malware remediation -> ``os_security_alert``

Reading other processes' log entries needs an admin user (some entries need root / Full Disk Access);
``holo doctor`` reports when the log is not readable.
"""
from __future__ import annotations

import json
import re
from datetime import datetime

from guardian.models import SecurityEvent
from guardian.platform_utils import os_name, run_cmd, which

LAST_STATUS: dict = {}
AUTH_KEYWORDS = ("failed password", "authentication failure", "invalid user", "accepted password",
                 "accepted publickey", "incorrect password", "sudo:", "not in the sudoers", "authentication error",
                 "disconnected from authenticating")
# Only real protection events. A bare "XProtect" match flagged routine messages such as "Added yara rules from XProtect.bundle".
ALERT_RE = re.compile(r"(malware|remediat|blocked .*(launch|execut|open)|blocking .*(launch|execut)|quarantin|"
                      r"known (bad|malicious)|threat (found|detected)|XProtect (detected|blocked|found))", re.I)
BENIGN_RE = re.compile(r"(added .*rules|loaded .*rules|yara rules|no (malware|threats)|scan (completed|finished|complete)|"
                       r"updat(ed|ing) (definitions|rules)|checking for|signature update|\bnot (a )?malware\b)", re.I)
AUTH_PREDICATE = '(process == "sshd") OR (process == "sudo") OR (process == "su") OR (process == "authd") OR (process == "loginwindow")'
ALERT_PREDICATE = '(process == "XProtectService") OR (process == "XProtect") OR (process == "syspolicyd") OR (process == "MRT") OR (process == "XprotectRemediator")'


def parse_ndjson(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def _fmt(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%d %H:%M:%S")


def _show(predicate: str, start: str) -> list[dict]:
    code, out, err = run_cmd(["log", "show", "--style", "ndjson", "--info", "--start", start, "--predicate", predicate],
                             timeout=40)
    if code != 0:
        raise OSError((err or out or "log show failed").strip()[:200])
    return parse_ndjson(out)


def _read(memory, ns: str, predicate: str) -> list[dict]:
    key = f"maclog:{ns}"
    cursor = memory.get_kv(key) if memory else None
    now = datetime.now()
    if cursor is None:  # first run: establish the cursor only
        if memory:
            memory.set_kv(key, _fmt(now))
        return []
    entries = _show(predicate, cursor)
    if memory:
        memory.set_kv(key, _fmt(now))
    return entries


def auth_event(entry: dict) -> SecurityEvent | None:
    msg = (entry.get("eventMessage") or "").strip()
    low = msg.lower()
    if not msg or not any(k in low for k in AUTH_KEYWORDS):
        return None
    proc = (entry.get("processImagePath") or "").rsplit("/", 1)[-1]
    # Normalise to the Linux wording so the existing brute-force / spraying logic applies.
    if "incorrect password" in low or "authentication error" in low:
        msg = f"authentication failure ({proc}): {msg}"
    return SecurityEvent("macos_unified_log", "auth_log_line", data={"path": "unified-log", "line": msg[:500]},
                         summary="Authentication log activity")


def alert_event(entry: dict) -> SecurityEvent | None:
    msg = (entry.get("eventMessage") or "").strip()
    proc = (entry.get("processImagePath") or "").rsplit("/", 1)[-1]
    if not msg or not ALERT_RE.search(msg) or BENIGN_RE.search(msg):
        return None
    data = {"kind": "gatekeeper_xprotect", "provider": "macos", "message": msg[:300], "process": proc,
            "base_score": 55, "path": None}
    return SecurityEvent("macos_unified_log", "os_security_alert", data=data, summary=f"OS security alert: {msg[:160]}")


def collect_auth(memory=None) -> list[SecurityEvent]:
    if os_name() != "darwin" or not which("log"):
        return []
    try:
        entries = _read(memory, "auth", AUTH_PREDICATE)
        LAST_STATUS["auth"] = "ok"
    except OSError as exc:
        LAST_STATUS["auth"] = str(exc)
        return []
    return [e for e in (auth_event(x) for x in entries) if e]


def collect_alerts(memory=None) -> list[SecurityEvent]:
    if os_name() != "darwin" or not which("log"):
        return []
    try:
        entries = _read(memory, "alerts", ALERT_PREDICATE)
        LAST_STATUS["alerts"] = "ok"
    except OSError as exc:
        LAST_STATUS["alerts"] = str(exc)
        return []
    return [e for e in (alert_event(x) for x in entries) if e]
