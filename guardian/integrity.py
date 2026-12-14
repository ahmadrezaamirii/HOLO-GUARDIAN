"""Self-integrity monitoring: detect tampering with the agent's own code, rules and configuration.

Why: file scanning deliberately skips the agent's folder (its rules/tests contain detection strings). Without this
module an attacker who can write there could silently disable the agent.

How
* A manifest of SHA-256 hashes covers ``guardian/**/*.py``, ``rules/**``, ``holo``, ``requirements.txt``, ``deploy/**``.
* The trusted baseline is kept in TWO places an attacker must both change: a JSON file OUTSIDE the project tree
  (per-user data dir, mode 0600) and a digest inside the agent database.
* ``config/config.yaml`` is tracked separately (it changes legitimately through ``holo setting``, which refreshes it).
* First run = trust-on-first-use. After a legitimate update run ``holo integrity --accept``.

Limits (honest): an attacker who is already root/the same user and knows this design can rewrite both stores and the
agent itself. For real protection install root-owned and read-only (see SECURITY.md) so that this check detects
*other* accounts and malware, and alerts out-of-band (Telegram) before they finish.
"""
from __future__ import annotations

import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path

from guardian.models import SecurityEvent
from guardian.platform_utils import data_dir, harden_path

GLOBS = ("guardian/**/*.py", "rules/**/*", "holo", "requirements.txt", "deploy/**/*")
KV_DIGEST = "integrity:code_digest"
RE_ALERT_SECONDS = 6 * 3600          # keep reminding while the tree is still modified


def _sha(path: Path) -> str | None:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def build_manifest(base: Path) -> dict:
    out: dict[str, str] = {}
    for pattern in GLOBS:
        for p in base.glob(pattern):
            if not p.is_file() or p.is_symlink() or "__pycache__" in p.parts or p.suffix == ".pyc":
                continue
            d = _sha(p)
            out[p.relative_to(base).as_posix()] = d or "UNREADABLE"
    return dict(sorted(out.items()))


def _digest(files: dict) -> str:
    return hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()


def baseline_path(base: Path) -> Path:
    return data_dir() / f"integrity-{hashlib.sha1(str(base.resolve()).encode()).hexdigest()[:10]}.json"  # noqa: S324 - not security relevant


def _config_sha(base: Path, config_path: str | Path | None) -> str | None:
    p = Path(config_path) if config_path else base / "config" / "config.yaml"
    return _sha(p) if p.is_file() else None


def _load(base: Path) -> dict | None:
    try:
        return json.loads(baseline_path(base).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _save(base: Path, files: dict, config_sha: str | None, version: str) -> None:
    p = baseline_path(base)
    p.parent.mkdir(parents=True, exist_ok=True)
    doc = {"version": version, "created": datetime.now(timezone.utc).isoformat(), "base": str(base.resolve()),
           "files": files, "config_sha": config_sha, "code_digest": _digest(files)}
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc, indent=1), encoding="utf-8")
    tmp.replace(p)
    harden_path(p)


def accept(base: Path, memory=None, config_path=None, version: str = "") -> dict:
    """Make the current tree the trusted baseline (call only after YOU verified/updated the code)."""
    files = build_manifest(base)
    _save(base, files, _config_sha(base, config_path), version)
    if memory is not None:
        memory.set_kv(KV_DIGEST, _digest(files))
    return {"files": len(files)}


def refresh_config_baseline(base: Path, config_path: str | Path | None = None) -> None:
    """Called after `holo setting` saves config.yaml, so legitimate edits do not raise alerts."""
    doc = _load(base)
    if doc is None:
        return
    _save(base, doc["files"], _config_sha(base, config_path), doc.get("version", ""))


def verify(base: Path, memory=None, config_path=None, version: str = "") -> dict:
    """Compare the tree with the baseline. state: ok | new_baseline | violation."""
    base = Path(base)
    current = build_manifest(base)
    doc = _load(base)
    kv = memory.get_kv(KV_DIGEST) if memory is not None else None
    res = {"state": "ok", "modified": [], "added": [], "removed": [], "config_changed": False, "notes": [],
           "files": len(current)}
    if doc is None:
        if kv:   # the database remembers a baseline but the external copy vanished: someone deleted it
            res["state"] = "violation"
            res["notes"].append("baseline file outside the project was deleted")
            return res
        accept(base, memory, config_path, version)
        res["state"] = "new_baseline"
        return res
    actual = _digest(doc.get("files", {}))            # recompute: never trust the digest field inside the file
    if actual != doc.get("code_digest"):
        res["state"] = "violation"
        res["notes"].append("baseline file was edited (its digest no longer matches its content)")
    if memory is not None:
        if not kv:                                   # database was reset: re-seed from the external baseline
            memory.set_kv(KV_DIGEST, actual)
        elif kv != actual:
            res["state"] = "violation"
            res["notes"].append("baseline file does not match the digest stored in the database (baseline tampered)")
    saved = doc.get("files", {})
    res["modified"] = sorted(k for k in current if k in saved and current[k] != saved[k])
    res["added"] = sorted(k for k in current if k not in saved)
    res["removed"] = sorted(k for k in saved if k not in current)
    new_cfg = _config_sha(base, config_path)
    res["config_changed"] = new_cfg != doc.get("config_sha")
    if res["modified"] or res["added"] or res["removed"] or res["config_changed"] or res["notes"]:
        res["state"] = "violation"
    return res


def to_event(res: dict) -> SecurityEvent | None:
    """One high-severity event per violation (re-sent every 6 h while unresolved)."""
    if res["state"] != "violation":
        return None
    code_changed = bool(res["modified"] or res["added"] or res["removed"] or res["notes"])
    parts = []
    for key in ("modified", "added", "removed"):
        if res[key]:
            parts.append(f"{len(res[key])} {key}")
    if res["config_changed"]:
        parts.append("config.yaml changed")
    parts += res["notes"]
    data = {"modified": res["modified"][:20], "added": res["added"][:20], "removed": res["removed"][:20],
            "config_changed": res["config_changed"], "notes": res["notes"],
            "base_score": 95 if code_changed else 60,
            "message": "agent integrity violation: " + ", ".join(parts),
            "kind": "integrity", "bucket": int(time.time() // RE_ALERT_SECONDS)}
    return SecurityEvent("integrity", "integrity_violation", data=data,
                         summary="Agent integrity violation: " + ", ".join(parts) +
                                 ("  (if you just updated: `holo integrity --accept`)" if not res["notes"] else ""))
