"""Conservative process termination. Verifies PID identity to avoid PID-reuse kills."""
import os

import psutil

PROTECTED_NAMES = {
    "systemd", "init", "launchd", "sshd", "dbus-daemon", "dbus-broker", "login", "agetty", "gdm", "lightdm",
    "sddm", "xorg", "xwayland", "kthreadd", "wininit.exe", "winlogon.exe", "csrss.exe", "lsass.exe",
    "services.exe", "smss.exe", "explorer.exe", "networkmanager", "systemd-journald", "systemd-logind",
    # Windows
    "system", "registry", "svchost.exe", "dwm.exe", "fontdrvhost.exe", "msmpeng.exe", "nissrv.exe", "securityhealthservice.exe",
    "lsm.exe", "spoolsv.exe", "taskhostw.exe", "sihost.exe", "ctfmon.exe", "audiodg.exe", "memcompression",
    # macOS
    "kernel_task", "windowserver", "loginwindow", "finder", "dock", "coreservicesd", "securityd", "opendirectoryd",
    "configd", "mds", "mds_stores", "syslogd", "notifyd", "distnoted", "cfprefsd", "trustd", "amfid", "endpointsecurityd",
    "xprotectservice", "syspolicyd", "tccd", "systemuiserver", "hidd", "powerd", "diskarbitrationd",
}


def _protected_pids() -> set:
    """Agent itself and every ancestor (the shell / terminal / service manager that started it)."""
    pids = {os.getpid(), 1}
    try:
        for parent in psutil.Process().parents():
            pids.add(parent.pid)
    except (psutil.Error, OSError):
        pass
    return pids


def terminate_process(pid: int, force: bool = False, timeout: float = 5.0,
                      expected_create_time: float | None = None, require_identity: bool = True) -> dict:
    if not isinstance(pid, int) or pid <= 0:
        return {"ok": False, "message": "invalid pid", "pid": pid}
    if pid in _protected_pids():
        return {"ok": False, "message": "refusing to terminate agent, its ancestors, or init", "pid": pid}
    if require_identity and expected_create_time is None:
        return {"ok": False, "message": "missing create_time; cannot verify PID identity", "pid": pid}
    try:
        proc = psutil.Process(pid)
        name = proc.name()
        create = proc.create_time()
        if proc.ppid() == 2 or name.lower() in PROTECTED_NAMES:  # kernel thread / critical system process
            return {"ok": False, "message": f"refusing to terminate protected process {name}", "pid": pid, "name": name}
    except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
        return {"ok": False, "message": str(e), "pid": pid}
    if expected_create_time is not None and abs(float(create) - float(expected_create_time)) > 0.01:
        return {"ok": False, "message": "PID identity changed; refusing to terminate", "pid": pid, "name": name}
    try:
        proc.kill() if force else proc.terminate()
        _gone, alive = psutil.wait_procs([proc], timeout=timeout)
        if alive:
            return {"ok": False, "message": "process did not exit after graceful terminate; no automatic escalation",
                    "pid": pid, "name": name}
        return {"ok": True, "message": f"terminated {name} (pid={pid})", "pid": pid, "name": name}
    except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
        return {"ok": False, "message": str(e), "pid": pid, "name": name}
