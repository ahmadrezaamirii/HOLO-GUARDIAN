"""Persistent incident aggregation: related events of one entity inside a time window form one incident."""
import re
from datetime import datetime, timedelta, timezone

_IP = re.compile(r"\bfrom\s+([0-9a-fA-F:.]+)")


def _parse(ts):
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return datetime.now(timezone.utc)


def entity_of(event) -> str:
    d = event.data or {}
    et = event.event_type
    if et == "auth_log_line":
        m = _IP.search(d.get("line", ""))
        return f"auth:{m.group(1)}" if m else "auth:unknown"
    if et == "integrity_violation":
        return "integrity:self"
    if et == "os_security_alert":
        return f"os:{d.get('kind', 'alert')}"
    if et in ("process_observed", "process_exec", "network_connection") and d.get("pid"):
        return f"proc:{d['pid']}"
    if et in ("file_observed", "malware_detection", "scan_error") and d.get("path"):
        return f"file:{d['path']}"
    if et == "persistence_observed" and d.get("path"):
        return f"persist:{d['path']}"
    return f"event:{et}"


class IncidentManager:
    def __init__(self, memory, window_seconds=600, min_score=50):
        self.memory = memory
        self.window = timedelta(seconds=int(window_seconds))
        self.min_score = float(min_score)

    def ingest(self, event):
        """Attach a scored event to an open incident (creating one if needed). Returns the incident or None."""
        if float(event.score or 0) < self.min_score:
            return None
        entity = entity_of(event)
        now = _parse(event.timestamp)
        inc = self.memory.find_open_incident(entity, (now - self.window).isoformat())
        if not inc:
            inc = {"incident_id": f"INC-{event.event_id[:8]}", "entity": entity, "status": "open",
                   "first_seen": event.timestamp, "last_seen": event.timestamp, "score": event.score,
                   "event_count": 0, "title": event.summary[:200], "event_ids": []}
        inc["last_seen"] = event.timestamp
        if event.score >= inc["score"]:
            inc["score"] = event.score
            inc["title"] = event.summary[:200]
        if event.event_id not in inc["event_ids"]:
            inc["event_ids"].append(event.event_id)
        inc["event_count"] = len(inc["event_ids"])
        self.memory.save_incident(inc)
        return inc
