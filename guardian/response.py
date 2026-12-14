"""Policy gate between detections/AI and privileged response adapters.

Design rules
------------
* The AI can only *confirm* (never initiate) a privileged action: its vocabulary is limited to
  none/alert/investigate/isolate_candidate, and ``isolate_candidate`` only becomes a concrete
  action when the deterministic score is already high.
* Every action passes through :class:`PolicyEngine` (fail-closed on unknown mode/flags).
* In ``confirm`` mode the concrete action is stored with the decision and executed only after
  an operator approves it (``holo approve <id>``).
"""
from datetime import datetime, timezone

from guardian.adapters.network import block_network_endpoint
from guardian.adapters.process import terminate_process
from guardian.adapters.quarantine import quarantine_file
from guardian.models import SecurityEvent
from guardian.policy.engine import PolicyEngine

ALLOWED_ACTIONS = PolicyEngine.ACTIONS
AI_ACTIONS = {"none", "alert", "investigate", "isolate_candidate"}


class ResponseController:
    def __init__(self, cfg, memory):
        self.cfg = cfg
        self.policy_engine = PolicyEngine(cfg)
        self.mode = self.policy_engine.mode()
        self.policy = cfg.get("response", {})
        self.detection = cfg.get("detection", {})
        self.memory = memory
        self.allow_network_block = self.policy.get("allow_network_block", False) is True
        self.allow_process_terminate = self.policy.get("allow_process_terminate", False) is True
        self.allow_quarantine = self.policy.get("allow_quarantine", False) is True
        self.quarantine_root = self.policy.get("quarantine_dir")
        self.last_decision_id = None

    # ── decision ─────────────────────────────────────────────────────────
    def _concrete_action(self, event):
        """Map an event to the privileged action that would address it (or None)."""
        if event.event_type in ("file_observed", "malware_detection"):
            return "quarantine_file"
        if event.event_type == "network_connection":
            return "block_network"
        if event.event_type == "process_observed":
            return "terminate_process"
        if event.event_type in ("os_security_alert", "integrity_violation"):
            return None  # informational: the OS/AV already acted, or the change is not ours to undo
        # process_exec comes from auditd after the process has already exited – no kill possible.
        return None

    def _preferred(self, event, ai_result):
        medium = float(self.detection.get("medium_risk_score", 50))
        high = float(self.detection.get("high_risk_score", 80))
        preferred = "alert"
        ai_confirms = False
        if isinstance(ai_result, dict):
            candidate = str(ai_result.get("recommended_action") or "").lower()
            risk = str(ai_result.get("risk") or "").lower()
            try:
                conf = float(ai_result.get("confidence") or 0)
            except (TypeError, ValueError):
                conf = 0.0
            if candidate in AI_ACTIONS and candidate != "none":
                preferred = candidate
            if risk in ("high", "critical") and conf >= 0.7 and preferred == "alert":
                preferred = "investigate"
            ai_confirms = candidate == "isolate_candidate" and risk in ("high", "critical") and conf >= 0.8
        # Deterministic scanner / high-score evidence can request a concrete action.
        # Policy flags still gate execution; AI never initiates privileged actions alone.
        score_now = float(event.score or 0)
        if (event.event_type == "malware_detection" and score_now >= high
                and self.policy.get("prefer_quarantine_on_malware", True) is not False):
            # Quarantine confirmed scanner hits when explicitly configured.
            preferred = "quarantine_file"
        elif ai_confirms and score_now >= high:
            preferred = self._concrete_action(event) or "isolate_candidate"
        elif score_now >= high and preferred in ("alert", "investigate", "isolate_candidate"):
            # High deterministic score without AI: propose the matching concrete action so confirm-mode
            # operators see something actionable in `holo pending`. In `controlled` mode this would act
            # with no human and no AI second opinion, so it needs an explicit opt-in.
            concrete = self._concrete_action(event)
            if concrete and (self.mode == "confirm" or self.policy.get("allow_autonomous_without_ai", False) is True):
                preferred = concrete
        return preferred, medium

    def handle(self, event, ai_result=None):
        preferred, medium = self._preferred(event, ai_result)
        if float(event.score or 0) < medium:
            return "none"
        proposed = preferred if preferred in PolicyEngine.PRIVILEGED else None
        result = None
        if self.mode == "alert_only":
            action, status, why = "alert", "logged", "alert-only policy"
        elif self.mode == "confirm":
            if proposed:
                action, status, why = "isolate_candidate", "pending_confirmation", "human confirmation required"
            else:
                action, status, why = (preferred if preferred != "none" else "investigate"), "proposed", "non-destructive policy"
                proposed = None
        else:
            action, status, why, result = self._controlled(event, preferred)
            proposed = None
        if result:
            event.data = dict(event.data or {})
            event.data["execution_result"] = result
        self.last_decision_id = self.memory.add_decision(datetime.now(timezone.utc).isoformat(), event.event_id, action, status,
                                 why + (f" | exec={result.get('ok')}" if result else ""), proposed=proposed)
        return action

    def _controlled(self, event, preferred):
        d = event.data or {}
        if preferred in ("none", "alert", "investigate", "isolate_candidate"):
            return preferred, "proposed", "non-destructive policy", None
        action, reason = self.policy_engine.authorize(event, preferred, mode_override="controlled")
        if action != preferred:
            return "isolate_candidate", "denied", reason.replace("_", " "), None
        if preferred == "quarantine_file" and event.event_type in ("file_observed", "malware_detection"):
            path = d.get("path")
            if not path:
                return "investigate", "failed", "missing file path", None
            # TOCTOU: if the proposal stored a content hash, refuse when the file changed since then.
            expected = d.get("sha256")
            if expected:
                try:
                    from guardian.adapters.quarantine import _sha256
                    from pathlib import Path as _P
                    if _P(path).is_file() and not _P(path).is_symlink():
                        current = _sha256(_P(path))
                        if current and current != expected:
                            return "investigate", "failed", "file content changed since proposal (hash mismatch)", None
                except OSError:
                    pass
            result = quarantine_file(path, reason=event.summary, quarantine_root=self.quarantine_root,
                                     allow_system_paths=self.policy.get("allow_system_path_quarantine", False) is True)
            return "quarantine_file", "executed" if result.get("ok") else "failed", "quarantine attempted", result
        if preferred == "block_network" and event.event_type == "network_connection":
            remote = d.get("remote") or (f"{d.get('remote_host')}:{d.get('remote_port')}" if d.get("remote_host") else "")
            result = block_network_endpoint(remote, "out",
                                            allow_private=self.policy.get("allow_private_network_block", False) is True,
                                            protected_hosts=self.policy.get("protected_hosts") or ())
            return "block_network", "executed" if result.get("ok") else "failed", "network block attempted", result
        if preferred == "terminate_process" and event.event_type == "process_observed":
            pid = d.get("pid")
            if not isinstance(pid, int):
                return "investigate", "failed", "invalid pid", None
            result = terminate_process(pid, False, expected_create_time=d.get("create_time"))
            return "terminate_process", "executed" if result.get("ok") else "failed", "process termination attempted", result
        return "investigate", "proposed", "action not valid for this event type", None

    # ── human confirmation ───────────────────────────────────────────────
    def execute_confirmed(self, decision_id):
        """Execute a pending decision after operator approval (flags still apply)."""
        dec = self.memory.get_decision(int(decision_id))
        if not dec:
            return {"ok": False, "message": f"decision {decision_id} not found"}
        if dec["status"] != "pending_confirmation" or not dec.get("proposed"):
            return {"ok": False, "message": f"decision {decision_id} is not pending (status={dec['status']})"}
        ttl = float(self.policy.get("pending_ttl_hours", 24) or 0)
        if ttl > 0:
            try:
                age_h = (datetime.now(timezone.utc) - datetime.fromisoformat(str(dec["timestamp"]).replace("Z", "+00:00"))).total_seconds() / 3600
            except ValueError:
                age_h = 0.0
            if age_h > ttl:
                self.memory.resolve_decision(decision_id, "expired", f"proposal older than {ttl:g}h")
                return {"ok": False, "message": f"proposal #{decision_id} expired ({age_h:.0f}h old, limit {ttl:g}h); the situation may have changed"}
        row = self.memory.get_event(dec["event_id"])
        if not row:
            return {"ok": False, "message": "original event no longer in database"}
        event = SecurityEvent.from_dict(row)
        action, status, why, result = self._controlled(event, dec["proposed"])
        if status == "denied":   # blocked by a policy flag: keep it pending so enabling the flag + re-approving works
            return {"ok": False, "message": f"not executed ({why}). The proposal stays pending; enable the matching "
                                            f"response.allow_* flag in config and approve again."}
        ok = status == "executed" and bool(result and result.get("ok"))
        self.memory.resolve_decision(decision_id, "approved_executed" if ok else f"approved_{status}",
                                     f"{why} | exec={result.get('ok') if result else False}")
        return result or {"ok": False, "message": f"{action}: {why}"}

    def deny(self, decision_id):
        dec = self.memory.get_decision(int(decision_id))
        if not dec or dec["status"] != "pending_confirmation":
            return False
        self.memory.resolve_decision(decision_id, "denied_by_operator", "operator rejected the proposal")
        return True
