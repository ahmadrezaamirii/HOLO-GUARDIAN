"""Small, deterministic multi-event correlation engine (time-window based)."""
import re
from datetime import datetime, timedelta, timezone

_IP = re.compile(r"\bfrom\s+([0-9a-fA-F:.]+)")


def _parse(ts):
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


class CorrelationEngine:
    def __init__(self, memory, window_seconds=120):
        self.memory = memory
        self.window = timedelta(seconds=int(window_seconds))

    def score(self, event):
        now = _parse(event.timestamp) or datetime.now(timezone.utc)
        # Time-window query: a busy cycle (hundreds of events) must not push relevant
        # events out of view the way a fixed "last N rows" lookup did.
        recent = [r for r in self.memory.events_since((now - self.window).isoformat())
                  if r["event_id"] != event.event_id]
        score, reasons = 0, []
        d = event.data or {}
        if event.event_type == "network_connection" and d.get("pid"):
            pid = d["pid"]
            if any(r["event_type"] == "process_observed" and (r["data"] or {}).get("pid") == pid and r["score"] >= 40
                   for r in recent):
                score += 25
                reasons.append("suspicious process correlated with network activity")
        if event.event_type == "process_observed":
            pid = d.get("pid")
            if event.score >= 40 and any(
                    r["event_type"] == "network_connection" and (r["data"] or {}).get("pid") == pid
                    and (r["data"] or {}).get("remote_host") for r in recent):
                score += 25
                reasons.append("process has recent network activity")
        if event.event_type == "file_observed":
            path = d.get("path", "")
            if path and any(r["event_type"] == "process_observed" and path == (r["data"] or {}).get("exe") for r in recent):
                score += 35
                reasons.append("new/changed file is executing")
        if event.event_type == "auth_log_line":
            line = d.get("line", "")
            if "failed password" in line.lower() or "authentication failure" in line.lower():
                m = _IP.search(line)
                if m:
                    ip = m.group(1)
                    count = 1 + sum(1 for r in recent if r["event_type"] == "auth_log_line"
                                    and ip in _IP.findall((r["data"] or {}).get("line", "")))  # exact match, not substring
                    if count >= 3:
                        score += 30
                        reasons.append(f"authentication failures clustered from {ip}")
        return score, reasons
