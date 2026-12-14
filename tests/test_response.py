"""Unit tests for ResponseController policy."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from guardian.models import SecurityEvent
from guardian.response import ResponseController


class FakeMemory:
    def __init__(self):
        self.decisions = []

    def add_decision(self, *args, **kwargs):
        self.decisions.append(args)
        return len(self.decisions)


def _cfg(mode="alert_only", **resp):
    return {
        "agent": {"mode": mode},
        "mode": mode,
        "response": {
            "allow_network_block": False,
            "allow_process_terminate": False,
            "allow_quarantine": False,
            **resp,
        },
    }


def test_alert_only_never_destructive():
    mem = FakeMemory()
    rc = ResponseController(_cfg("alert_only"), mem)
    e = SecurityEvent(
        source="system",
        event_type="process_observed",
        score=90,
        severity="high",
        data={"pid": 99999, "name": "evil"},
        summary="high risk",
    )
    action = rc.handle(e, {"recommended_action": "terminate_process", "risk": "high", "confidence": 0.9})
    assert action == "alert"


def test_confirm_downgrades_destructive():
    mem = FakeMemory()
    rc = ResponseController(_cfg("confirm", allow_process_terminate=True), mem)
    e = SecurityEvent(
        source="system",
        event_type="process_observed",
        score=90,
        severity="high",
        data={"pid": 99999},
        summary="x",
    )
    action = rc.handle(e, {"recommended_action": "isolate_candidate", "risk": "high", "confidence": 0.9})
    assert action == "isolate_candidate"


def test_low_score_returns_none():
    mem = FakeMemory()
    rc = ResponseController(_cfg("alert_only"), mem)
    e = SecurityEvent(source="s", event_type="t", score=10, severity="info", summary="ok")
    assert rc.handle(e) == "none"


if __name__ == "__main__":
    test_alert_only_never_destructive()
    test_confirm_downgrades_destructive()
    test_low_score_returns_none()
    print("All response tests passed")


def test_confirm_mode_proposes_quarantine_for_high_scanner_hit_by_default(tmp_path):
    """Regression (seen on real Kali): default config (prefer_quarantine_on_malware=False) must still create a pending
    proposal in confirm mode, with or without a non-committal AI 'isolate_candidate'."""
    from guardian.config import load_config
    from guardian.db import Memory
    from guardian.models import SecurityEvent
    from guardian.response import ResponseController
    for ai in (None, {"recommended_action": "isolate_candidate", "risk": "medium", "confidence": 0.5}):
        cfg = load_config("/nonexistent/config.yaml", resolve=False)
        cfg["agent"]["mode"] = "confirm"
        mem = Memory(str(tmp_path / f"d{bool(ai)}.db"))
        for et in ("malware_detection", "file_observed"):
            ResponseController(cfg, mem).handle(SecurityEvent("s", et, score=90, data={"path": "/tmp/x.sh"}), ai)
        pend = mem.list_decisions("pending_confirmation")
        assert len(pend) == 2 and all(d["proposed"] == "quarantine_file" for d in pend)


def test_alert_only_never_proposes(tmp_path):
    from guardian.config import load_config
    from guardian.db import Memory
    from guardian.models import SecurityEvent
    from guardian.response import ResponseController
    cfg = load_config("/nonexistent/config.yaml", resolve=False)
    mem = Memory(str(tmp_path / "a.db"))
    ResponseController(cfg, mem).handle(SecurityEvent("s", "malware_detection", score=95, data={"path": "/tmp/x.sh"}))
    assert mem.list_decisions("pending_confirmation") == []
