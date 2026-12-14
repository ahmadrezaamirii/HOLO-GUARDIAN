import re
from shutil import which

from guardian.collectors.system import run_readonly_command


def scan_with_clamav(path: str, timeout: int = 60) -> dict:
    """Scan one file. ``clean`` is True ONLY on a verified clean result (exit code 0);
    errors/timeouts yield ``clean=None`` so they are never mistaken for a clean file."""
    cmd = which("clamdscan") or which("clamscan")
    if not cmd:
        return {"available": False, "clean": None, "scanner": "clamav", "message": "ClamAV not installed"}
    args = [cmd, "--no-summary"]
    if cmd.endswith("clamdscan"):
        args.append("--fdpass")  # the daemon runs as another user; pass the descriptor instead
    result = run_readonly_command(args + ["--", path], timeout=timeout)
    output = ((result.get("stdout") or "") + "\n" + (result.get("stderr") or ""))[-3000:]
    if result.get("error"):
        return {"available": True, "clean": None, "scanner": "clamav", "error": result["error"], "output": output}
    rc = result.get("returncode")
    infected = rc == 1 or bool(re.search(r"FOUND\s*$", output, re.I | re.M))
    if infected:
        return {"available": True, "clean": False, "scanner": "clamav", "returncode": rc, "output": output}
    if rc == 0:
        return {"available": True, "clean": True, "scanner": "clamav", "returncode": rc, "output": output}
    return {"available": True, "clean": None, "scanner": "clamav", "returncode": rc,
            "error": f"clamav exited with code {rc}", "output": output}
