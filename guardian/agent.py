"""HOLO Guardian agent orchestration."""
from __future__ import annotations

import logging
import signal
import threading
import time
from datetime import datetime, timezone

from guardian.ai import AIAnalyzer
from guardian.collectors.auth import collect_auth_events
from guardian.collectors.auditd import collect_audit_events
from guardian.collectors.files import collect_files
from guardian.collectors.osalerts import collect_os_alerts
from guardian.collectors.persistence import collect_persistence
from guardian.collectors.security_tools import collect_security_tools
from guardian.collectors.system import collect_network, collect_processes, system_facts
from guardian.correlation import CorrelationEngine
from guardian.detection import _in_temp, _severity, score_event
from guardian.incidents.manager import IncidentManager, entity_of
from guardian.models import SecurityEvent
from guardian.notify.desktop import send_desktop_notification
from guardian.notify.telegram import TelegramNotifier
from guardian.notify.throttle import NotificationThrottle
from guardian.realtime import EventBus, FileEventWatcher
from guardian.response import ResponseController
from guardian.scan import FileScanner

log = logging.getLogger("holo")


def PathName(path):
    return str(path).replace("\\", "/").rsplit("/", 1)[-1]


def _now():
    return datetime.now(timezone.utc).isoformat()


class GuardianAgent:
    def __init__(self, cfg: dict, memory):
        self.cfg = cfg
        self.memory = memory
        self.ai = AIAnalyzer(cfg.get("ai", {}))
        self.response = ResponseController(cfg, memory)
        self.detection_cfg = cfg.get("detection", {})
        self.notify_cfg = cfg.get("notify", {})
        self.telegram = TelegramNotifier(self.notify_cfg.get("telegram", {}))
        self.desktop_enabled = bool(self.notify_cfg.get("desktop", True))
        self.correlation = CorrelationEngine(memory, self.detection_cfg.get("correlation_window_seconds", 120))
        self.incidents = IncidentManager(memory, cfg.get("incidents", {}).get("window_seconds", 600),
                                         self.detection_cfg.get("medium_risk_score", 50))
        self.throttle = NotificationThrottle(self.notify_cfg.get("cooldown_seconds", 300),
                                             self.notify_cfg.get("max_per_minute", 6))
        self.scanner = FileScanner(cfg, memory)
        from guardian.chat import ChatAgent
        self.chat = ChatAgent(cfg, memory, scanner=self.scanner)
        self._chat_thread = None
        self.bus = EventBus()
        self.health: dict = {}
        self.watcher = None
        self._facts_emitted = False
        self._last_tool_check = 0.0
        self._last_prune = 0.0
        self._stop = threading.Event()
        self._quarantine_dir = cfg.get("response", {}).get("quarantine_dir")
        self._start_watcher()

    def _integrity_events(self) -> list:
        icfg = self.cfg.get("integrity", {})
        base = self.cfg.get("_base_dir")
        if icfg.get("enabled", True) is False or not base:
            return []
        now = time.monotonic()
        if now - getattr(self, "_last_integrity", -1e9) < float(icfg.get("interval_seconds", 60)):
            return []
        self._last_integrity = now
        from pathlib import Path

        import guardian
        from guardian import integrity
        res = integrity.verify(Path(base), self.memory, self.cfg.get("_config_path"), guardian.__version__)
        self.integrity_state = res["state"]
        if res["state"] == "new_baseline":
            log.info("integrity: baseline created for %d files", res["files"])
        ev = integrity.to_event(res)
        return [ev] if ev else []

    def _skip_dirs(self) -> list:
        """Directories never scanned: quarantine, the agent's own folder (avoids self false positives: its YARA rules,
        tests and detection patterns contain the very strings they look for) and user-configured exclusions."""
        from pathlib import Path
        t = self.cfg.get("telemetry", {})
        out = [self._quarantine_dir] if self._quarantine_dir else []
        base = self.cfg.get("_base_dir")
        if t.get("exclude_self", True) is not False and base:
            out.append(str(base))
        for e in t.get("exclude_paths", []) or []:
            p = Path(str(e)).expanduser()
            out.append(str(p if p.is_absolute() else Path(base or ".") / p))
        return out

    # ── real-time FIM ────────────────────────────────────────────────────
    def _start_watcher(self):
        t = self.cfg.get("telemetry", {})
        if not (t.get("files", True) and t.get("realtime_fim", False)):
            return
        skip = self._skip_dirs()
        w = FileEventWatcher(t.get("watched_paths", []), t.get("file_extensions", []), self.bus, skip_dirs=skip)
        if w.start():
            self.watcher = w
            log.info("real-time file monitoring enabled")
        else:
            log.warning("telemetry.realtime_fim is on but 'watchdog' is not installed; using polling only")

    # ── collection ───────────────────────────────────────────────────────
    def _run_collector(self, name, fn):
        """One failing collector must never take down the whole cycle."""
        try:
            events = fn() or []
            self.health[name] = {"ok": True, "error": None, "events": len(events), "at": _now()}
            return events
        except Exception as exc:  # noqa: BLE001 - isolation boundary
            self.health[name] = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "events": 0, "at": _now()}
            log.warning("collector %s failed: %s", name, exc)
            return []

    def collect(self):
        t = self.cfg.get("telemetry", {})
        events = []
        if not self._facts_emitted:
            events.append(SecurityEvent("agent", "system_facts", data=system_facts(), summary="System facts collected"))
            self._facts_emitted = True
        events += self._run_collector("integrity", self._integrity_events)
        if t.get("processes", True):
            events += self._run_collector("processes", collect_processes)
        if t.get("network", True):
            events += self._run_collector("network", collect_network)
        if t.get("security_tools", True):
            interval = float(self.cfg.get("agent", {}).get("tool_check_interval_seconds", 300))
            if time.monotonic() - self._last_tool_check >= interval or self._last_tool_check == 0.0:
                self._last_tool_check = time.monotonic()
                events += self._run_collector("security_tools", collect_security_tools)
        if t.get("auth_logs", True):
            events += self._run_collector("auth", lambda: collect_auth_events(self.memory))
        if t.get("auditd", True):
            events += self._run_collector("auditd", lambda: collect_audit_events(self.memory))
        if t.get("os_alerts", True):
            events += self._run_collector("os_alerts", lambda: collect_os_alerts(self.memory))
        if t.get("files", True):
            skip = self._skip_dirs()
            events += self._run_collector("files", lambda: collect_files(
                t.get("watched_paths", []), t.get("file_extensions", []), self.memory, skip_dirs=skip))
            if self.watcher:
                events += self._run_collector("realtime_fim", self.watcher.drain)
        if t.get("persistence", True):
            events += self._run_collector("persistence", lambda: collect_persistence(self.memory))
        return events

    # ── scanning ─────────────────────────────────────────────────────────
    @staticmethod
    def _compact_report(report: dict) -> dict:
        """What gets stored on the file event: a readable summary of what was checked and what it said."""
        return {"verdict": report["verdict"], "scanned": report["scanned"],
                "engines": {k: ("detected" if v.get("clean") is False else "clean" if v.get("clean") else
                                "unavailable" if not v.get("available") else "error")
                            for k, v in report["engines"].items()},
                "signature": (report.get("signature") or {}).get("status"),
                "signer": (report.get("signature") or {}).get("signer"),
                "reputation": (report.get("reputation") or {}).get("verdict")}

    def _scan_file(self, event):
        d = event.data or {}
        path = d.get("path")
        if not path or not self.scanner.enabled:
            return []
        report = self.scanner.scan(path, d.get("sha256"), int(d.get("size") or 0))
        event.data = dict(d)
        event.data["scan"] = self._compact_report(report)
        out = []
        if report.get("skipped") == "file too large":
            out.append(SecurityEvent("scanner", "scan_skipped", data={"path": path, "reason": "file too large"},
                                     summary="Malware scan skipped: file too large"))
        sig = report.get("signature") or {}
        if sig.get("status") == "NotSigned" and _in_temp(path) and not report["detections"]:
            event.score = min(100.0, float(event.score) + 15)  # unsigned executable dropped in a risky place
            event.severity = _severity(event.score, self.detection_cfg)
            event.summary += " | unsigned executable"
        if report["detections"]:
            score = float(report["score"])
            engines = sorted({x["scanner"] for x in report["detections"]})
            out.append(SecurityEvent(
                "scanner", "malware_detection", severity="high" if score >= 80 else "medium", score=score,
                data={"path": path, "sha256": report.get("sha256") or d.get("sha256"), "scans": report["detections"],
                      "min_score": score, "engines": engines},
                summary=f"Malware scanner reported a detection ({', '.join(engines)}): {PathName(path)}"))
        if report["errors"]:  # a scan that FAILED (or could not run) is not a clean scan: make it visible
            out.append(SecurityEvent(
                "scanner", "scan_error", data={"path": path, "errors": report["errors"]},
                summary=f"Malware scan failed ({', '.join(e['scanner'] for e in report['errors'])}): {PathName(path)}"))
        return out

    # ── pipeline ─────────────────────────────────────────────────────────
    def process(self, event, sink=None):
        # Phase 1 (one transaction): dedup, correlate, score, persist.
        with self.memory.batch():
            if not self.memory.add_event(event):
                return None  # duplicate telemetry must not change counters, scores or responses
            correlation = self.correlation.score(event)
            event = score_event(event, self.memory, self.detection_cfg, correlation)
            self.memory.update_event(event)

        # Phase 2 (no open transaction): slow, external work.
        generated = self._scan_file(event) if event.event_type == "file_observed" else []
        ai_result = None
        threshold = float(self.detection_cfg.get("medium_risk_score", 50))
        if event.score >= threshold and self.ai.active:
            try:
                ai_result = self.ai.analyze(event, self.memory.recent(self.ai.context_events + 1))
            except Exception as exc:  # noqa: BLE001
                event.data = dict(event.data or {})
                event.data["ai_error"] = str(exc)[:300]

        # Phase 3 (one transaction): decide, aggregate, persist.
        with self.memory.batch():
            action = self.response.handle(event, ai_result)
            incident = self.incidents.ingest(event)
            self.memory.update_event(event)
        if event.severity in ("medium", "high"):
            self._notify(event, action, ai_result, incident)
        result = (event, ai_result, action)
        if sink is not None:
            sink.append(result)
        for child in generated:
            self.process(child, sink)
        return result

    # ── notifications ────────────────────────────────────────────────────
    def _notify(self, event, action, ai_result, incident=None):
        key = f"{entity_of(event)}|{event.severity}|{event.event_type}"
        if not self.throttle.allow(key):
            return
        title = f"HOLO Guardian [{event.severity.upper()}]"
        extra = f" id={self.response.last_decision_id}" if action == "isolate_candidate" and self.response.last_decision_id else ""
        body = f"{event.summary[:200]}\nscore={event.score:.0f} action={action}{extra}"
        if self.desktop_enabled:
            try:
                send_desktop_notification(title, body, urgency="critical" if event.severity == "high" else "normal")
            except Exception:  # noqa: BLE001
                pass
        try:
            self.telegram.notify_event(event, action, ai_result)
        except Exception:  # noqa: BLE001
            pass

    def _telegram_command_handler(self, cmd, args):
        return self.chat.command(cmd, args, session="telegram")

    def _chat_loop(self):
        """Two-way Telegram: free text -> AI assistant, /commands -> direct. Runs beside the monitoring loop."""
        skipped = self.telegram.drain()          # never act on messages sent while we were offline
        if skipped:
            log.info("telegram: skipped %d old message(s)", skipped)
        self.telegram.send("🛡 HOLO Guardian online. Send /help — or just talk to me.")
        backoff, warned = 2, False
        while not self._stop.is_set():
            ok = self.telegram.poll_messages(lambda t: self.chat.handle(t, session="telegram"), timeout=25)
            if ok:
                backoff, warned = 2, False
                continue
            if not warned:
                warned = True
                print(f"[HOLO Guardian] Telegram unreachable: {self.telegram.last_error} "
                      f"(set notify.telegram.proxy if Telegram is blocked); retrying in the background")
            self._stop.wait(backoff)
            backoff = min(backoff * 2, 60)

    def start_chat_listener(self):
        if self._chat_thread or not (self.telegram.ready and self.telegram.interactive):
            return False
        self._chat_thread = threading.Thread(target=self._chat_loop, name="holo-telegram-chat", daemon=True)
        self._chat_thread.start()
        return True

    # ── main loops ───────────────────────────────────────────────────────
    def run_once(self):
        results: list = []
        for event in self.collect():
            try:
                self.process(event, results)
            except Exception as exc:  # noqa: BLE001 - one bad event must not abort the cycle
                log.exception("failed to process %s event: %s", event.event_type, exc)
        if self.telegram.ready and not self._chat_thread:
            try:
                self.telegram.poll_commands(self._telegram_command_handler)
            except Exception:  # noqa: BLE001
                pass
        self._maintenance()
        return results

    def _maintenance(self):
        if time.monotonic() - self._last_prune > 3600:
            self._last_prune = time.monotonic()
            try:
                self.memory.prune(int(self.cfg.get("agent", {}).get("retention_days", 14)))
            except Exception as exc:  # noqa: BLE001
                log.warning("prune failed: %s", exc)
            try:
                ttl = float(self.cfg.get("response", {}).get("pending_ttl_hours", 24) or 0)
                n = self.memory.expire_stale_pending(ttl)
                if n:
                    log.info("expired %d stale pending proposal(s)", n)
            except Exception as exc:  # noqa: BLE001
                log.warning("expire pending failed: %s", exc)

    def stop(self, *_):
        self._stop.set()

    def run_forever(self):
        interval = max(1, int(self.cfg.get("agent", {}).get("interval_seconds", 5)))
        print(f"[HOLO Guardian] started | mode={self.cfg.get('agent', {}).get('mode')} | interval={interval}s")
        if self.start_chat_listener():
            print("[HOLO Guardian] Telegram chat is live (send /help to your bot)")
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    signal.signal(sig, self.stop)
                except (ValueError, OSError):
                    pass
        try:
            while not self._stop.is_set():
                started = time.monotonic()
                try:
                    for event, _ai, action in self.run_once():
                        if event.severity in ("medium", "high"):
                            print(f"[{event.severity.upper()}] {event.summary} | score={event.score:.0f} | action={action}")
                except KeyboardInterrupt:
                    break
                except Exception as exc:  # noqa: BLE001
                    log.exception("loop error: %s", exc)
                    print(f"[HOLO Guardian] loop error: {exc}")
                self._stop.wait(max(0.5, interval - (time.monotonic() - started)))
        except KeyboardInterrupt:
            pass
        finally:
            if self.watcher:
                self.watcher.stop()
            print("\n[HOLO Guardian] stopped")
