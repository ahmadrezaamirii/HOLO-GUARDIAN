class PolicyEngine:
    """Final safety gate. AI recommendations are untrusted input.

    Fail-closed: an unknown mode behaves like ``alert_only`` and every privileged
    action additionally needs its explicit ``response.allow_*`` flag.
    """
    ACTIONS = {"none", "alert", "investigate", "isolate_candidate", "quarantine_file", "block_network", "terminate_process"}
    PRIVILEGED = {"quarantine_file", "block_network", "terminate_process"}
    FLAGS = {
        "quarantine_file": ("allow_quarantine", "quarantine_disabled"),
        "block_network": ("allow_network_block", "network_block_disabled"),
        "terminate_process": ("allow_process_terminate", "process_terminate_disabled"),
    }
    MODES = {"alert_only", "confirm", "controlled"}

    def __init__(self, cfg):
        self.cfg = cfg or {}

    def mode(self, override=None):
        mode = str(override or self.cfg.get("agent", {}).get("mode", "alert_only")).strip().lower().replace("-", "_")
        return mode if mode in self.MODES else "alert_only"

    def authorize(self, event, requested, mode_override=None):
        if requested not in self.ACTIONS:
            return "investigate", "invalid_action"
        mode = self.mode(mode_override)
        if mode == "alert_only":
            return "alert", "alert_only"
        if mode == "confirm" and requested in self.PRIVILEGED:
            return "isolate_candidate", "approval_required"
        if requested in self.PRIVILEGED:
            flag, reason = self.FLAGS[requested]
            if self.cfg.get("response", {}).get(flag, False) is not True:
                return "isolate_candidate", reason
        return requested, "authorized"
