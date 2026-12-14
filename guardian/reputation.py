"""Online file-hash reputation lookups (VirusTotal, MalwareBazaar).

PRIVACY: only the SHA-256 *hash* of a file is ever sent. File contents are never uploaded, and nothing is
looked up unless ``reputation.enabled`` is true and an API key is configured. Results are cached locally.

Flow position: local engines (ClamAV / YARA / Defender / signature) run first; this online step only runs for
files the local engines did not already flag.
"""
from __future__ import annotations

import json
import time
from collections import deque
from datetime import datetime, timezone

import requests

VERDICTS = ("malicious", "suspicious", "clean", "unknown", "error", "rate_limited", "disabled")
CACHE_TTL = {"malicious": 7 * 86400, "suspicious": 86400, "clean": 86400, "unknown": 6 * 3600}


def _today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


class ReputationService:
    def __init__(self, cfg: dict | None, memory=None, getter=None, poster=None, clock=time.monotonic):
        import os
        self.cfg = cfg or {}
        self.memory = memory
        self.enabled = self.cfg.get("enabled", False) is True
        self.providers = [str(p).lower() for p in (self.cfg.get("providers") or ["virustotal"])]
        self.timeout = int(self.cfg.get("timeout_seconds", 8))
        self.min_engines = int(self.cfg.get("min_engines", 3))
        self.per_minute = int(self.cfg.get("max_per_minute", 4))   # VirusTotal free tier: 4/min
        self.per_day = int(self.cfg.get("max_per_day", 450))       # ... and 500/day
        self.vt_key = os.getenv(self.cfg.get("virustotal_key_env", "VT_API_KEY"), "")
        self.mb_key = os.getenv(self.cfg.get("malwarebazaar_key_env", "MB_API_KEY"), "")
        self._get = getter or requests.get
        self._post = poster or requests.post
        self._clock = clock
        self._calls: deque = deque()
        self._failures = 0
        self._open_until = 0.0
        self.last_error: str | None = None

    # ── availability ─────────────────────────────────────────────────────
    def configured_providers(self) -> list[str]:
        out = []
        if "virustotal" in self.providers and self.vt_key:
            out.append("virustotal")
        if "malwarebazaar" in self.providers and self.mb_key:
            out.append("malwarebazaar")
        return out

    @property
    def active(self) -> bool:
        return self.enabled and bool(self.configured_providers())

    # ── limits ───────────────────────────────────────────────────────────
    def _allow(self) -> bool:
        now = self._clock()
        if now < self._open_until:
            return False
        while self._calls and now - self._calls[0] > 60:
            self._calls.popleft()
        if self.per_minute > 0 and len(self._calls) >= self.per_minute:
            return False
        if self.memory is not None and self.per_day > 0:
            used = int(self.memory.get_kv(f"rep:day:{_today()}", "0") or 0)
            if used >= self.per_day:
                return False
            self.memory.set_kv(f"rep:day:{_today()}", str(used + 1))
        self._calls.append(now)
        return True

    # ── providers ────────────────────────────────────────────────────────
    def _virustotal(self, sha256: str) -> dict:
        r = self._get(f"https://www.virustotal.com/api/v3/files/{sha256}", headers={"x-apikey": self.vt_key},
                      timeout=self.timeout)
        if r.status_code == 404:
            return {"provider": "virustotal", "verdict": "unknown"}
        if r.status_code == 429:
            return {"provider": "virustotal", "verdict": "rate_limited"}
        if r.status_code in (401, 403):
            raise RuntimeError("VirusTotal rejected the API key")
        r.raise_for_status()
        attrs = (r.json().get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        mal, sus = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values()) or 0
        label = ((attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")) or ""
        verdict = "malicious" if mal >= self.min_engines else "suspicious" if (mal + sus) > 0 else "clean"
        return {"provider": "virustotal", "verdict": verdict, "malicious": mal, "suspicious": sus, "total": total,
                "label": label}

    def _malwarebazaar(self, sha256: str) -> dict:
        r = self._post("https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": sha256},
                       headers={"Auth-Key": self.mb_key}, timeout=self.timeout)
        if r.status_code in (401, 403):
            raise RuntimeError("MalwareBazaar rejected the API key")
        r.raise_for_status()
        body = r.json()
        status = body.get("query_status")
        if status == "ok":
            first = (body.get("data") or [{}])[0]
            return {"provider": "malwarebazaar", "verdict": "malicious", "label": first.get("signature") or ""}
        return {"provider": "malwarebazaar", "verdict": "unknown"}

    # ── public API ───────────────────────────────────────────────────────
    def lookup(self, sha256: str | None) -> dict:
        """Return {"verdict","providers":[...],"cached":bool,...}. Never raises."""
        if not self.enabled:
            return {"verdict": "disabled", "providers": []}
        if not sha256 or len(sha256) != 64:
            return {"verdict": "unknown", "providers": [], "reason": "no sha256"}
        if not self.configured_providers():
            return {"verdict": "error", "providers": [], "error": "no API key configured"}
        if self.memory is not None:
            cached = self.memory.get_reputation(sha256)
            if cached:
                age = time.time() - cached["checked_at"]
                if age < CACHE_TTL.get(cached["result"].get("verdict"), 3600):
                    return {**cached["result"], "cached": True}
        if not self._allow():
            return {"verdict": "rate_limited", "providers": []}
        results, verdict = [], "unknown"
        rank = {"malicious": 4, "suspicious": 3, "clean": 2, "unknown": 1, "rate_limited": 0}
        try:
            for name in self.configured_providers():
                res = self._virustotal(sha256) if name == "virustotal" else self._malwarebazaar(sha256)
                results.append(res)
                if rank.get(res["verdict"], 0) > rank.get(verdict, 0):
                    verdict = res["verdict"]
            self._failures, self.last_error = 0, None
            if verdict == "unknown" and any(r.get("verdict") == "rate_limited" for r in results):
                verdict = "rate_limited"   # provider throttled us: not the same as "never seen"
        except Exception as exc:  # noqa: BLE001 - network/provider failure must never break the pipeline
            self._failures += 1
            self.last_error = str(exc)[:200]
            if self._failures >= 3:
                self._open_until = self._clock() + 600
                self._failures = 0
            return {"verdict": "error", "providers": results, "error": self.last_error}
        out = {"verdict": verdict, "providers": results}
        if self.memory is not None and verdict != "rate_limited":
            self.memory.set_reputation(sha256, out)
        return out

    @staticmethod
    def score(result: dict) -> float:
        """Map a reputation verdict to an event score."""
        if result.get("verdict") == "malicious":
            top = max((p.get("malicious", 0) for p in result.get("providers", [])), default=0)
            mb = any(p.get("provider") == "malwarebazaar" and p.get("verdict") == "malicious"
                     for p in result.get("providers", []))
            return 90.0 if (mb or top >= 10) else 80.0
        if result.get("verdict") == "suspicious":
            return 55.0
        return 0.0

    def test_connection(self) -> tuple[bool, str]:
        if not self.enabled:
            return True, "online reputation disabled (local-only scanning)"
        if not self.configured_providers():
            return False, "enabled but no API key found (set VT_API_KEY / MB_API_KEY)"
        try:
            probe = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"  # EICAR test file SHA-256
            res = self._virustotal(probe) if "virustotal" in self.configured_providers() else self._malwarebazaar(probe)
            return True, f"reachable via {res['provider']} (EICAR verdict: {res['verdict']})"
        except Exception as exc:  # noqa: BLE001
            return False, str(exc)[:200]


def dumps(result: dict) -> str:
    return json.dumps(result, ensure_ascii=False, default=str)
