"""Read-only security-posture checks (firewall, AV, OS protections) for Linux, macOS and Windows.

Each check yields a ``security_tool_status`` event with ``status`` in
``ok | disabled | not_found | error``. ``disabled`` means the protection exists but is OFF.
"""
from __future__ import annotations

import hashlib
import json

from guardian.collectors.system import command_exists, run_readonly_command
from guardian.models import SecurityEvent
from guardian.platform_utils import os_name, powershell

SOCKETFILTER = "/usr/libexec/ApplicationFirewall/socketfilterfw"


def _event(tool, result, status="ok", detail=""):
    stdout = result.get("stdout", "")
    data = {"tool": tool, "status": status, "returncode": result.get("returncode"),
            "stdout": stdout[-4000:], "stderr": result.get("stderr", "")[-2000:],
            "stdout_hash": hashlib.sha256(stdout.encode(errors="replace")).hexdigest(), "detail": detail}
    if result.get("error"):
        data["error"] = result["error"]
        data["status"] = "error"
    return SecurityEvent(source="security_tool", event_type="security_tool_status", data=data,
                         summary=f"Security tool status: {tool}" + (f" ({detail})" if detail else ""))


def _missing(tool, why):
    return _event(tool, {"returncode": 1, "stderr": why}, "not_found")


# ── Linux ────────────────────────────────────────────────────────────────
def _linux():
    out = []
    if command_exists("ufw"):
        r = run_readonly_command(["ufw", "status", "verbose"])
        st = "ok" if "status: active" in r.get("stdout", "").lower() else "disabled"
        out.append(_event("ufw", r, st if r.get("returncode") == 0 else "ok"))
    elif command_exists("firewall-cmd"):
        r = run_readonly_command(["firewall-cmd", "--state"])
        out.append(_event("firewalld", r, "ok" if "running" in r.get("stdout", "") else "disabled"))
    elif command_exists("iptables"):
        out.append(_event("iptables", run_readonly_command(["iptables", "-L", "-n"])))
    elif command_exists("nft"):
        out.append(_event("nftables", run_readonly_command(["nft", "list", "ruleset"])))
    else:
        out.append(_missing("firewall", "no supported firewall command"))
    return out


# ── macOS ────────────────────────────────────────────────────────────────
def _darwin():
    out = []
    r = run_readonly_command([SOCKETFILTER, "--getglobalstate"])
    on = "enabled" in r.get("stdout", "").lower() or "state = 1" in r.get("stdout", "").lower() or "state = 2" in r.get("stdout", "").lower()
    out.append(_event("macos_firewall", r, "ok" if on else "disabled"))
    r = run_readonly_command(["spctl", "--status"])
    out.append(_event("gatekeeper", r, "ok" if "enabled" in r.get("stdout", "").lower() else "disabled"))
    r = run_readonly_command(["csrutil", "status"])
    out.append(_event("sip", r, "ok" if "enabled" in r.get("stdout", "").lower() else "disabled"))
    r = run_readonly_command(["fdesetup", "status"])
    out.append(_event("filevault", r, "ok" if "is on" in r.get("stdout", "").lower() else "disabled"))
    return out


# ── Windows ──────────────────────────────────────────────────────────────
_DEFENDER_PS = ("Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,"
                "BehaviorMonitorEnabled,AntivirusSignatureAge,IsTamperProtected | ConvertTo-Json -Compress")


def _windows():
    out = []
    code, so, se = powershell(_DEFENDER_PS, timeout=25)
    res = {"returncode": code, "stdout": so, "stderr": se}
    try:
        st = json.loads(so)
        off = [k for k in ("AntivirusEnabled", "RealTimeProtectionEnabled", "BehaviorMonitorEnabled") if st.get(k) is False]
        age = st.get("AntivirusSignatureAge")
        if off:
            out.append(_event("defender", res, "disabled", "off: " + ", ".join(off)))
        elif isinstance(age, int) and age > 7:
            out.append(_event("defender", res, "error", f"signatures {age} days old"))
        else:
            out.append(_event("defender", res, "ok"))
    except ValueError:  # third-party AV replaces Defender, or cmdlet unavailable
        out.append(_event("defender", res, "not_found", "Get-MpComputerStatus unavailable (third-party AV?)"))
    r = run_readonly_command(["netsh", "advfirewall", "show", "allprofiles", "state"])
    states = [ln.split()[-1].lower() for ln in r.get("stdout", "").splitlines() if ln.strip().lower().startswith("state")]
    out.append(_event("windows_firewall", r, "ok" if states and all(s == "on" for s in states) else "disabled"))
    return out


def collect_security_tools() -> list[SecurityEvent]:
    system = os_name()
    results = {"linux": _linux, "darwin": _darwin, "windows": _windows}.get(system, lambda: [])()
    if command_exists("clamdscan"):
        results.append(_event("clamdscan", run_readonly_command(["clamdscan", "--version"])))
    elif command_exists("clamscan"):
        results.append(_event("clamscan", run_readonly_command(["clamscan", "--version"])))
    elif system != "windows":  # on Windows, Defender is the built-in engine
        results.append(_missing("clamav", "ClamAV not installed"))
    return results
