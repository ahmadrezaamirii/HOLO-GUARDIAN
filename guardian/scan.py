"""Unified file scanner: LOCAL engines first, ONLINE reputation last.

    1. size / type gate
    2. local engines     ClamAV · YARA · Microsoft Defender (Windows)         (nothing leaves the machine)
    3. trust signal      code-signature check (Windows Authenticode / macOS codesign)
    4. online reputation SHA-256 hash lookup (VirusTotal / MalwareBazaar)       (only the hash leaves the machine)
                         – skipped when a local engine already flagged the file

Used by the agent (every new/changed file) and by ``holo scan <path>`` (on-demand).
"""
from __future__ import annotations

from pathlib import Path

from guardian.collectors.files import MAX_HASH_BYTES, sha256_file
from guardian.reputation import ReputationService
from guardian.scanners.clamav import scan_with_clamav
from guardian.scanners.native import check_signature, scan_with_defender, signable
from guardian.scanners.yara import scan_with_yara
from guardian.platform_utils import os_name

# Seen-unavailable engines are reported once per process, not once per file.
_REPORTED_UNAVAILABLE: set = set()


def _tri(v):
    """True/False are explicit; anything 'auto'-like means: use the engine if it is installed."""
    if isinstance(v, bool):
        return v
    t = str(v).strip().lower()
    return "auto" if t in ("auto", "") else t in ("1", "true", "yes", "on")


class FileScanner:
    def __init__(self, cfg: dict, memory=None, reputation: ReputationService | None = None):
        self.cfg = cfg or {}
        self.scfg = self.cfg.get("malware_scan", {})
        self.memory = memory
        self.reputation = reputation or ReputationService(self.cfg.get("reputation", {}), memory)

    @property
    def enabled(self) -> bool:
        return self.scfg.get("enabled", True) is not False

    def _engines(self):
        """[(name, requested)] where requested is True (must run) or 'auto' (run if installed)."""
        win = os_name() == "windows"
        return [("clamav", _tri(self.scfg.get("clamav", "auto"))),
                ("yara", _tri(self.scfg.get("yara", "auto"))),
                ("defender", _tri(self.scfg.get("defender", "auto")) if win else False)]

    def _run(self, name: str, path: str) -> dict:
        t = int(self.scfg.get("timeout_seconds", 60))
        if name == "clamav":
            return scan_with_clamav(path, t)
        if name == "yara":
            return scan_with_yara(path, self.scfg.get("yara_rules_dir", "rules"), int(self.scfg.get("yara_timeout_seconds", 20)))
        return scan_with_defender(path, max(t, 90))

    def scan(self, path: str, sha256: str | None = None, size: int | None = None) -> dict:
        """Scan one file. Returns a report dict (never raises)."""
        report: dict = {"path": path, "sha256": sha256, "engines": {}, "detections": [], "errors": [],
                        "signature": None, "reputation": None, "verdict": "clean", "score": 0.0, "scanned": False}
        p = Path(path)
        try:
            size = p.stat().st_size if size is None else size
        except OSError as exc:
            report.update(verdict="unscanned", errors=[{"scanner": "-", "error": f"cannot read file: {exc}"}])
            return report
        if size > int(self.scfg.get("max_file_size_mb", 50)) * 1024 * 1024:
            report.update(verdict="unscanned", skipped="file too large")
            return report
        if not self.enabled:
            report.update(verdict="unscanned", skipped="malware_scan disabled")
            return report

        # 1) local engines ---------------------------------------------------
        ran = 0
        for name, requested in self._engines():
            if requested is False:
                continue
            res = self._run(name, path)
            report["engines"][name] = {k: v for k, v in res.items() if k in ("available", "clean", "matches", "error", "message", "threats")}
            if not res.get("available"):
                if requested is True and name not in _REPORTED_UNAVAILABLE:
                    _REPORTED_UNAVAILABLE.add(name)
                    report["errors"].append({"scanner": name, "error": res.get("message") or "scanner unavailable"})
                continue
            ran += 1
            if res.get("clean") is False:
                if name == "yara":
                    sc = float(res.get("max_score", 60))
                else:
                    sc = 90.0
                report["detections"].append({"scanner": name, "score": sc, "detail": res})
            elif res.get("clean") is None and res.get("error"):
                report["errors"].append({"scanner": name, "error": res["error"]})
        report["scanned"] = ran > 0
        if ran == 0 and not report["errors"] and "__none__" not in _REPORTED_UNAVAILABLE:
            _REPORTED_UNAVAILABLE.add("__none__")
            report["errors"].append({"scanner": "all", "error": "no local malware scanner available "
                                     "(install ClamAV or yara-python; Windows uses Defender) – file NOT scanned"})
        if report["detections"]:
            report["verdict"] = "malicious"
            report["score"] = max(d["score"] for d in report["detections"])

        # 2) trust signal ----------------------------------------------------
        if self.scfg.get("signature_check", True) is not False and signable(path):
            report["signature"] = check_signature(path)
            sig = report["signature"]
            if sig.get("status") in ("HashMismatch", "Invalid") and report["verdict"] == "clean":
                # A signature that no longer matches the file means it was modified after signing.
                report["verdict"], report["score"] = "suspicious", max(report["score"], 60.0)
        # 3) online reputation – only for files no local engine flagged ------
        if self.reputation.enabled and report["verdict"] != "malicious":
            digest = sha256 or sha256_file(p, MAX_HASH_BYTES)
            report["sha256"] = digest
            rep = self.reputation.lookup(digest)
            report["reputation"] = rep
            rs = self.reputation.score(rep)
            if rs:
                report["detections"].append({"scanner": "reputation", "score": rs, "detail": rep})
                report["verdict"] = "malicious" if rep.get("verdict") == "malicious" else "suspicious"
                report["score"] = max(report["score"], rs)
        return report
