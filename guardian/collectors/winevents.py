"""Windows Event Log collectors (read-only, via the built-in ``wevtutil``).

Channels used (all optional – a missing/unreadable channel is reported by ``holo doctor``):
  Security   4625 failed logon · 4624 RDP logon · 4720 user created · 4728/4732/4756 added to a privileged
             group · 4698 scheduled task created · 1102 audit log cleared · 4688 process creation*
  System     7045 service installed · 104 log cleared
  Defender   1116/1117 malware detected/handled · 5001/5010/5012 protection disabled
  Sysmon     1 process creation (if Sysmon is installed)
  (* 4688 only exists when "Audit Process Creation" (+ command line) is enabled, Sysmon is better.)

Reading the Security log requires an elevated token.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from guardian.models import SecurityEvent
from guardian.platform_utils import os_name, run_cmd, which

LAST_STATUS: dict = {}  # channel -> detail (surfaced by `holo doctor`)
_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
_PRIVILEGED_GROUPS = re.compile(r"administrators|domain admins|enterprise admins|remote desktop users|backup operators", re.I)

CH_SECURITY = "Security"
CH_SYSTEM = "System"
CH_DEFENDER = "Microsoft-Windows-Windows Defender/Operational"
CH_SYSMON = "Microsoft-Windows-Sysmon/Operational"


# ── parsing (pure functions, unit-tested with fixtures) ──────────────────
def parse_events(xml_text: str) -> list[dict]:
    """Parse the concatenated <Event> documents printed by ``wevtutil qe /f:xml``."""
    if not xml_text.strip():
        return []
    if re.search(r"<!(DOCTYPE|ENTITY)", xml_text, re.I):   # no legitimate event log contains a DTD: refuse entity tricks
        return []
    try:
        root = ET.fromstring("<Events>" + re.sub(r"<\?xml[^>]*\?>", "", xml_text) + "</Events>")  # noqa: S314  # nosec B314 - DTD/entities rejected above
    except ET.ParseError:
        return []
    out = []
    for ev in root:
        sysn = ev.find("e:System", _NS)
        if sysn is None:
            continue
        def txt(tag, _s=sysn):
            n = _s.find(f"e:{tag}", _NS)
            return (n.text or "") if n is not None else ""
        tc = sysn.find("e:TimeCreated", _NS)
        fields: dict[str, str] = {}
        data = ev.find("e:EventData", _NS)
        if data is not None:
            for i, d in enumerate(data.findall("e:Data", _NS)):
                fields[d.get("Name") or f"#{i}"] = (d.text or "").strip()
        try:
            eid, rid = int(txt("EventID") or 0), int(txt("EventRecordID") or 0)
        except ValueError:
            continue                                        # one malformed record must not drop the whole batch
        out.append({"event_id": eid, "record_id": rid,
                    "channel": txt("Channel"), "computer": txt("Computer"),
                    "time": tc.get("SystemTime") if tc is not None else None, "fields": fields})
    return out


def _clean_ip(ip: str) -> str:
    ip = (ip or "").strip()
    if ip in ("-", "", "::1", "127.0.0.1") or ip.lower() == "localhost":
        return ""
    return ip.replace("::ffff:", "")


def auth_event(rec: dict) -> SecurityEvent | None:
    """4625/4624 -> an `auth_log_line` in the same text shape the Linux detector understands."""
    f, eid = rec["fields"], rec["event_id"]
    user, ip = f.get("TargetUserName", ""), _clean_ip(f.get("IpAddress", ""))
    if eid == 4625:
        invalid = f.get("SubStatus", "").lower() == "0xc0000064"  # user name does not exist
        line = (f"Failed password for {'invalid user ' if invalid else ''}{user} from {ip or 'local'} "
                f"port 0 (windows logon type {f.get('LogonType', '?')}, status {f.get('Status', '?')})")
    elif eid == 4624 and f.get("LogonType") == "10" and ip:  # RemoteInteractive == RDP
        line = f"Accepted password for {user} from {ip} port 0 (windows RDP logon)"
    else:
        return None
    return SecurityEvent("windows_eventlog", "auth_log_line", data={"path": "EventLog:Security", "line": line,
                                                                      "record_id": rec["record_id"]},
                         summary="Authentication log activity")


def alert_event(rec: dict) -> SecurityEvent | None:
    """Security-relevant OS events -> `os_security_alert` with a deterministic base score."""
    f, eid, ch = rec["fields"], rec["event_id"], rec["channel"]
    kind = score = None
    detail = ""
    if eid in (1102, 104):
        kind, score, detail = "audit_log_cleared", 60, "Windows event log was cleared"
    elif eid == 4720:
        kind, score, detail = "user_created", 30, f"user account created: {f.get('TargetUserName', '?')} by {f.get('SubjectUserName', '?')}"
    elif eid in (4728, 4732, 4756):
        group = f.get("TargetUserName", "")
        if _PRIVILEGED_GROUPS.search(group):
            kind, score, detail = "privileged_group_change", 45, f"{f.get('MemberName', '?')} added to {group}"
    elif eid == 4698:
        kind, score, detail = "scheduled_task_created", 30, f"scheduled task created: {f.get('TaskName', '?')}"
    elif eid == 7045 and ch == CH_SYSTEM:
        kind, score = "service_installed", 30
        detail = f"service installed: {f.get('ServiceName', f.get('#0', '?'))} -> {f.get('ImagePath', f.get('#1', '?'))}"
    elif ch == CH_DEFENDER and eid in (1116, 1117):
        kind, score = ("malware_detected" if eid == 1116 else "malware_action"), 75
        threat = f.get("Threat Name") or f.get("ThreatName") or "?"
        detail = f"Defender {'detected' if eid == 1116 else 'handled'}: {threat} {f.get('Path', '')}".strip()
    elif ch == CH_DEFENDER and eid in (5001, 5010, 5012, 5007):
        if eid == 5007:  # configuration changed: only exclusions / disabling are interesting
            blob = " ".join(f.values()).lower()
            if "exclusions" not in blob and "disable" not in blob:
                return None
            kind, score, detail = "defender_config_changed", 40, "Defender configuration/exclusion changed"
        else:
            kind, score, detail = "protection_disabled", 60, "Defender protection was disabled"
    if not kind:
        return None
    data = {"kind": kind, "provider": "windows", "channel": ch, "event_id": eid, "message": detail,
            "base_score": score, "record_id": rec["record_id"], "path": f.get("Path") or None}
    return SecurityEvent("windows_eventlog", "os_security_alert", data=data, summary=f"OS security alert: {detail}")


def exec_event(rec: dict) -> SecurityEvent | None:
    """Sysmon 1 / Security 4688 -> `process_exec` (short-lived process visibility on Windows)."""
    f, eid = rec["fields"], rec["event_id"]
    if rec["channel"] == CH_SYSMON and eid == 1:
        image, cmd, parent, pid, ppid, user = (f.get("Image", ""), f.get("CommandLine", ""), f.get("ParentImage", ""),
                                               f.get("ProcessId"), f.get("ParentProcessId"), f.get("User", ""))
    elif eid == 4688:
        image, cmd, parent = f.get("NewProcessName", ""), f.get("CommandLine", ""), f.get("ParentProcessName", "")
        pid, ppid, user = f.get("NewProcessId"), f.get("ProcessId"), f.get("SubjectUserName", "")
    else:
        return None
    def num(v):
        try:
            return int(v, 0)  # 4688 prints hex pids (0x1a4)
        except (TypeError, ValueError):
            return None
    name = image.replace("\\", "/").rsplit("/", 1)[-1]
    data = {"pid": num(pid), "ppid": num(ppid), "name": name, "exe": image, "cmdline": [cmd] if cmd else [name],
            "parent_name": parent.replace("\\", "/").rsplit("/", 1)[-1], "parent_exe": parent, "username": user,
            "audit_id": f"{rec['channel']}:{rec['record_id']}", "source": "windows_eventlog"}
    return SecurityEvent("windows_eventlog", "process_exec", data=data, summary=f"Process created: {name} {cmd[:100]}")


# ── collection ───────────────────────────────────────────────────────────
def _query(channel: str, record_gt: int | None, count: int = 300, newest_first: bool = False) -> str:
    xpath = f"*[System[EventRecordID>{record_gt}]]" if record_gt is not None else "*"
    code, out, err = run_cmd(["wevtutil", "qe", channel, f"/q:{xpath}", f"/c:{count}",
                              f"/rd:{'true' if newest_first else 'false'}", "/f:xml"], timeout=20)
    if code != 0:
        raise OSError((err or out or "wevtutil failed").strip()[:200])
    return out


def _read_channel(memory, channel: str, ns: str, max_events: int = 300) -> list[dict]:
    """New records since the stored EventRecordID cursor (one independent cursor per consumer `ns`).
    The first run only establishes the cursor: no flood of historical events."""
    key = f"winevt:{ns}:{channel}"
    cur = memory.get_kv(key) if memory else None
    if cur is None:
        newest = parse_events(_query(channel, None, 1, newest_first=True))
        if memory:
            memory.set_kv(key, str(newest[0]["record_id"] if newest else 0))
        return []
    recs = parse_events(_query(channel, int(cur), max_events))
    if recs and memory:
        memory.set_kv(key, str(max(r["record_id"] for r in recs)))
    return recs


def _safe(channel: str, fn):
    try:
        out = fn()
        LAST_STATUS[channel] = "ok"
        return out
    except OSError as exc:
        LAST_STATUS[channel] = str(exc) or "unreadable"
        return []


def collect_auth(memory=None) -> list[SecurityEvent]:
    if os_name() != "windows" or not which("wevtutil"):
        return []
    recs = _safe("auth:" + CH_SECURITY, lambda: _read_channel(memory, CH_SECURITY, "auth"))
    return [e for e in (auth_event(r) for r in recs) if e]


def collect_alerts(memory=None) -> list[SecurityEvent]:
    if os_name() != "windows" or not which("wevtutil"):
        return []
    events: list[SecurityEvent] = []
    for channel in (CH_SECURITY, CH_SYSTEM, CH_DEFENDER, CH_SYSMON):
        recs = _safe(channel, lambda c=channel: _read_channel(memory, c, "alerts"))
        for r in recs:
            ev = alert_event(r) or exec_event(r)
            if ev:
                events.append(ev)
    return events
