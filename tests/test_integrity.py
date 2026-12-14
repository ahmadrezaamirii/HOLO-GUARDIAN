"""Self-integrity: tampering with the agent's own files must be detected."""
import pytest

from guardian import integrity
from guardian.agent import GuardianAgent
from guardian.config import load_config
from guardian.db import Memory
from guardian.detection import score_event


@pytest.fixture()
def proj(tmp_path, monkeypatch):
    monkeypatch.setattr(integrity, "data_dir", lambda: tmp_path / "state")
    base = tmp_path / "holo"
    (base / "guardian").mkdir(parents=True); (base / "rules").mkdir(); (base / "config").mkdir()
    (base / "guardian" / "a.py").write_text("print(1)\n")
    (base / "rules" / "r.yar").write_text("rule x { condition: true }\n")
    (base / "holo").write_text("#!/usr/bin/env python3\n")
    (base / "config" / "config.yaml").write_text("agent: {mode: alert_only}\n")
    (base / "guardian" / "__pycache__").mkdir()
    (base / "guardian" / "__pycache__" / "a.pyc").write_bytes(b"x")
    return base, Memory(str(tmp_path / "m.db"))


def test_first_run_creates_baseline_then_ok_and_ignores_pycache(proj):
    base, mem = proj
    assert integrity.verify(base, mem)["state"] == "new_baseline"
    r = integrity.verify(base, mem)
    assert r["state"] == "ok" and r["files"] == 3 and not any("pyc" in k for k in integrity.build_manifest(base))


def test_modified_added_removed_and_config(proj):
    base, mem = proj
    integrity.verify(base, mem)
    (base / "guardian" / "a.py").write_text("import os; os.system('x')\n")
    (base / "guardian" / "evil.py").write_text("x")
    (base / "rules" / "r.yar").unlink()
    (base / "config" / "config.yaml").write_text("agent: {mode: controlled}\n")
    r = integrity.verify(base, mem)
    assert r["state"] == "violation" and r["modified"] == ["guardian/a.py"] and r["added"] == ["guardian/evil.py"]
    assert r["removed"] == ["rules/r.yar"] and r["config_changed"]
    ev = integrity.to_event(r)
    assert ev.event_type == "integrity_violation" and score_event(ev, None, {"baseline_learning": False}).score >= 90


def test_config_only_change_is_medium_not_critical(proj):
    base, mem = proj
    integrity.verify(base, mem)
    (base / "config" / "config.yaml").write_text("agent: {mode: alert_only}\nextra: 1\n")
    ev = integrity.to_event(integrity.verify(base, mem))
    sc = score_event(ev, None, {"baseline_learning": False})
    assert 55 <= sc.score < 80


def test_deleting_external_baseline_is_detected(proj, tmp_path):
    base, mem = proj
    integrity.verify(base, mem)
    integrity.baseline_path(base).unlink()
    r = integrity.verify(base, mem)
    assert r["state"] == "violation" and "deleted" in r["notes"][0]


def test_editing_baseline_to_hide_changes_is_detected(proj):
    import json
    base, mem = proj
    integrity.verify(base, mem)
    (base / "guardian" / "a.py").write_text("evil\n")
    p = integrity.baseline_path(base)
    doc = json.loads(p.read_text()); doc["files"] = integrity.build_manifest(base); p.write_text(json.dumps(doc))
    r = integrity.verify(base, mem)
    assert r["state"] == "violation" and any("edited" in n or "tampered" in n for n in r["notes"])
    doc["code_digest"] = integrity._digest(doc["files"]); p.write_text(json.dumps(doc))   # attacker also fixes the digest field
    r = integrity.verify(base, mem)
    assert r["state"] == "violation" and any("tampered" in n for n in r["notes"])


def test_database_reset_reseeds_without_false_alarm_but_still_sees_changes(proj, tmp_path):
    base, mem = proj
    integrity.verify(base, mem)
    fresh = Memory(str(tmp_path / "fresh.db"))
    assert integrity.verify(base, fresh)["state"] == "ok"
    (base / "guardian" / "a.py").write_text("changed\n")
    assert integrity.verify(base, Memory(str(tmp_path / "fresh2.db")))["state"] == "violation"


def test_accept_after_legit_update_and_config_refresh(proj):
    base, mem = proj
    integrity.verify(base, mem)
    (base / "guardian" / "a.py").write_text("print(2)\n")
    assert integrity.verify(base, mem)["state"] == "violation"
    integrity.accept(base, mem)
    assert integrity.verify(base, mem)["state"] == "ok"
    (base / "config" / "config.yaml").write_text("agent: {mode: confirm}\n")
    integrity.refresh_config_baseline(base)          # what save_config() does after `holo setting`
    assert integrity.verify(base, mem)["state"] == "ok"


def test_agent_emits_event_and_rate_limits_checks(proj, tmp_path):
    base, mem = proj
    cfg = load_config("/nonexistent/config/c.yaml", resolve=False)
    cfg["_base_dir"], cfg["notify"]["desktop"] = str(base), False
    a = GuardianAgent(cfg, mem)
    assert a._integrity_events() == []                      # baseline created
    (base / "guardian" / "a.py").write_text("tampered\n")
    assert a._integrity_events() == []                      # within interval: not re-hashed yet
    a._last_integrity = -1e9
    ev = a._integrity_events()
    assert len(ev) == 1 and ev[0].data["modified"] == ["guardian/a.py"]


def test_cli_integrity_exit_codes_and_accept(proj, capsys):
    from guardian import cli
    base, mem = proj
    cfg = {"_base_dir": str(base)}
    cli.cmd_integrity(cfg, mem, [])
    (base / "guardian" / "a.py").write_text("changed\n")
    with pytest.raises(SystemExit) as ex:
        cli.cmd_integrity(cfg, mem, [])
    assert ex.value.code == 1 and "modified  guardian/a.py" in capsys.readouterr().out
    cli.cmd_integrity(cfg, mem, ["--accept", "--yes"])
    cli.cmd_integrity(cfg, mem, [])
    assert "OK" in capsys.readouterr().out
