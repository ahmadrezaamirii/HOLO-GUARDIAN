"""OS-native scanning helpers: Microsoft Defender on-demand scan and code-signature verification.

These complement ClamAV/YARA so that Windows works out of the box (Defender is built in) and macOS/Windows
files get a *trust* signal (is it signed? is the signature intact?) in addition to the malware verdict.
"""
from __future__ import annotations

import glob
import json
import os
import re
from pathlib import Path

from guardian.collectors.system import run_readonly_command
from guardian.platform_utils import os_name, powershell, which

WIN_SIGNABLE = (".exe", ".dll", ".msi", ".scr", ".sys", ".cpl", ".ocx", ".ps1")
MAC_SIGNABLE = (".dylib", ".pkg", ".dmg", ".app", ".kext")


def defender_path() -> str | None:
    if os_name() != "windows":
        return None
    found = which("MpCmdRun.exe")
    if found:
        return found
    pf = os.environ.get("ProgramFiles", r"C:\Program Files")
    pd = os.environ.get("ProgramData", r"C:\ProgramData")
    cands = [str(Path(pf) / "Windows Defender" / "MpCmdRun.exe")]
    cands += sorted(glob.glob(str(Path(pd) / "Microsoft" / "Windows Defender" / "Platform" / "*" / "MpCmdRun.exe")),
                    reverse=True)  # newest platform version first
    return next((c for c in cands if Path(c).is_file()), None)


def parse_defender_output(returncode, text: str) -> dict:
    low = text.lower()
    if re.search(r"found no threats|no threats", low):
        return {"clean": True}
    m = re.search(r"found (\d+) threats?", low)
    if m and int(m.group(1)) > 0:
        return {"clean": False, "threats": int(m.group(1))}
    if returncode == 2:
        return {"clean": False, "threats": 1}
    return {"clean": None, "error": f"unexpected Defender result (exit {returncode})"}


def scan_with_defender(path: str, timeout: int = 120) -> dict:
    """Custom scan of one file. Remediation is disabled: HOLO's policy engine decides what happens next."""
    exe = defender_path()
    if not exe:
        return {"available": False, "clean": None, "scanner": "defender",
                "message": "Microsoft Defender (MpCmdRun.exe) not found"}
    r = run_readonly_command([exe, "-Scan", "-ScanType", "3", "-File", path, "-DisableRemediation"], timeout=timeout)
    if r.get("error"):
        return {"available": True, "clean": None, "scanner": "defender", "error": r["error"]}
    text = (r.get("stdout") or "") + "\n" + (r.get("stderr") or "")
    res = parse_defender_output(r.get("returncode"), text)
    res.update(available=True, scanner="defender", output=text[-1500:])
    return res


# ── signatures ───────────────────────────────────────────────────────────
def signable(path: str) -> bool:
    ext = Path(path).suffix.lower()
    system = os_name()
    return (system == "windows" and ext in WIN_SIGNABLE) or (system == "darwin" and ext in MAC_SIGNABLE)


def _ps_quote(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def parse_authenticode(stdout: str) -> dict:
    try:
        d = json.loads(stdout)
    except ValueError:
        return {"status": "unknown", "signed": None, "valid": None, "signer": None}
    status = str(d.get("Status") or "")
    # Get-AuthenticodeSignature may serialise the enum as a number: 0 == Valid, 2 == NotSigned
    names = {"0": "Valid", "1": "UnknownError", "2": "NotSigned", "3": "HashMismatch", "4": "NotTrusted"}
    status = names.get(status, status)
    return {"status": status, "signed": status != "NotSigned", "valid": status == "Valid",
            "signer": (d.get("Subject") or None)}


def check_signature(path: str, timeout: int = 20) -> dict:
    """Return {"available","signed","valid","signer","status"}. Never raises."""
    system = os_name()
    if system == "windows" and path.lower().endswith(WIN_SIGNABLE):
        script = (f"$s = Get-AuthenticodeSignature -LiteralPath {_ps_quote(path)}; "
                  "[pscustomobject]@{Status=[string]$s.Status; Subject=$s.SignerCertificate.Subject} | ConvertTo-Json -Compress")
        code, out, err = powershell(script, timeout=timeout)
        if code != 0 and not out.strip():
            return {"available": False, "signed": None, "valid": None, "signer": None, "status": "error", "error": err[:200]}
        return {"available": True, **parse_authenticode(out)}
    if system == "darwin" and path.lower().endswith(MAC_SIGNABLE):
        if path.lower().endswith(".pkg"):
            r = run_readonly_command(["pkgutil", "--check-signature", path], timeout=timeout)
            text = (r.get("stdout") or "") + (r.get("stderr") or "")
            signed = "signed by a developer certificate" in text.lower() or "status: signed" in text.lower()
            return {"available": True, "signed": signed, "valid": signed, "status": "Valid" if signed else "NotSigned",
                    "signer": None}
        r = run_readonly_command(["codesign", "--verify", "--strict", path], timeout=timeout)
        if r.get("error"):
            return {"available": False, "signed": None, "valid": None, "signer": None, "status": "error", "error": r["error"]}
        text = (r.get("stderr") or "") + (r.get("stdout") or "")
        if r.get("returncode") == 0:
            d = run_readonly_command(["codesign", "-dv", "--verbose=2", path], timeout=timeout)
            auth = re.search(r"Authority=(.+)", (d.get("stderr") or "") + (d.get("stdout") or ""))
            return {"available": True, "signed": True, "valid": True, "status": "Valid",
                    "signer": auth.group(1).strip() if auth else None}
        notsigned = "not signed at all" in text.lower()
        return {"available": True, "signed": not notsigned, "valid": False,
                "status": "NotSigned" if notsigned else "Invalid", "signer": None}
    return {"available": False, "signed": None, "valid": None, "signer": None, "status": "not_applicable"}
