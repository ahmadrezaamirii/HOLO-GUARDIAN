from __future__ import annotations
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from typing import Any
import json
import uuid


@dataclass
class SecurityEvent:
    source: str
    event_type: str
    severity: str = "info"
    score: float = 0.0
    summary: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    event_id: str = ""
    timestamp: str = ""

    def __post_init__(self):
        if not self.event_id:
            self.event_id = str(uuid.uuid4())
        if not self.timestamp:
            self.timestamp = datetime.now(timezone.utc).isoformat()
        if self.data is None:
            self.data = {}

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> SecurityEvent:
        return cls(source=d.get("source", ""), event_type=d.get("event_type", ""),
                   severity=d.get("severity", "info"), score=float(d.get("score") or 0),
                   summary=d.get("summary", ""), data=dict(d.get("data") or {}),
                   event_id=d.get("event_id", ""), timestamp=d.get("timestamp", ""))

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False)
