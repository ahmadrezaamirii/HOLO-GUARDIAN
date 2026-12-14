"""Cross-platform helpers for Linux / macOS / Windows."""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path


def os_name() -> str:
    """Return 'linux' | 'darwin' | 'windows' | 'other'."""
    s = platform.system().lower()
    if s == "linux":
        return "linux"
    if s == "darwin":
        return "darwin"
    if s in ("windows", "win32", "cygwin") or s.startswith("cygwin") or s.startswith("msys"):
        return "windows"
    return "other"


def is_admin() -> bool:
    """Best-effort check whether the process has elevated privileges."""
    try:
        if os_name() == "windows":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        return os.geteuid() == 0
    except Exception:
        return False


def _creationflags() -> int:
    # Never flash a console window when the agent runs as a Windows background task.
    return 0x08000000 if os_name() == "windows" else 0  # CREATE_NO_WINDOW


def run_cmd(cmd: list[str], timeout: int = 15, input_text: str | None = None) -> tuple[int, str, str]:
    """Run a command (no shell); return (returncode, stdout, stderr). Never raises."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False,
                           input=input_text, encoding="utf-8", errors="replace",
                           creationflags=_creationflags())
        return p.returncode, (p.stdout or ""), (p.stderr or "")
    except Exception as e:  # noqa: BLE001
        return -1, "", str(e)


def which(cmd: str) -> str | None:
    return shutil.which(cmd)


def powershell(script: str, timeout: int = 30) -> tuple[int, str, str]:
    """Run a PowerShell snippet (Windows PowerShell 5.1 or pwsh) without profile/UI."""
    exe = which("powershell") or which("pwsh")
    if not exe:
        return -1, "", "powershell not found"
    return run_cmd([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                   timeout=timeout)


def harden_path(path: str | Path, directory: bool = False) -> None:
    """Restrict a file/dir to the current user. POSIX: chmod 700/600. Windows: icacls (best effort)."""
    p = Path(path)
    try:
        if os_name() == "windows":
            user = os.environ.get("USERNAME")
            if user and which("icacls"):
                grant = f"{user}:(OI)(CI)F" if directory else f"{user}:F"
                run_cmd(["icacls", str(p), "/inheritance:r", "/grant:r", grant], timeout=10)
        else:
            os.chmod(p, 0o700 if directory else 0o600)
    except OSError:
        pass


def data_dir() -> Path:
    """State directory outside the code tree (integrity baseline, quarantine defaults).
    ``HOLO_STATE_DIR`` overrides it: installed services use a root-owned system directory so the service and the
    `holo` command always agree (the installer sets it)."""
    override = os.environ.get("HOLO_STATE_DIR")
    if override:
        return Path(override)
    system = os_name()
    if system == "windows":
        base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        return base / "HOLOGuardian"
    if system == "darwin":
        return Path.home() / "Library" / "Application Support" / "HOLOGuardian"
    return Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share")) / "holo-guardian"


def quarantine_dir(base: str | Path | None = None) -> Path:
    """Return a writable quarantine directory (mode 0700 / user-only ACL), creating it if needed."""
    p = Path(base) if base else data_dir() / "quarantine"
    first = not p.exists()
    p.mkdir(parents=True, exist_ok=True)
    if first:
        harden_path(p, directory=True)
    return p


# ── per-OS monitoring defaults ────────────────────────────────────────────
_EXT = {
    "common": [".sh", ".py", ".js", ".jar", ".bin", ".elf", ".so"],
    "linux": [".appimage", ".deb", ".rpm", ".run", ".pl", ".out"],
    "darwin": [".dmg", ".pkg", ".command", ".scpt", ".dylib", ".plist", ".mpkg"],
    "windows": [".exe", ".dll", ".msi", ".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".jse", ".hta", ".lnk", ".scr",
                ".com", ".wsf", ".iso", ".docm", ".xlsm", ".pptm", ".cpl", ".reg", ".sys"],
}


def default_extensions() -> list[str]:
    return sorted(set(_EXT["common"] + _EXT.get(os_name(), [])))


def default_watch_paths() -> list[str]:
    """Where malware typically lands: downloads, desktop and world-writable temp locations."""
    home = Path.home()
    system = os_name()
    cand: list[Path | str] = [home / "Downloads", home / "Desktop"]
    if system == "windows":
        cand += [os.environ.get("TEMP") or tempfile.gettempdir(), Path(os.environ.get("PUBLIC", "C:/Users/Public")),
                 Path(os.environ.get("APPDATA", home / "AppData/Roaming")) / "Microsoft/Windows/Start Menu/Programs/Startup"]
    elif system == "darwin":
        cand += ["/private/tmp", "/Users/Shared", home / "Library/LaunchAgents"]
    else:
        cand += ["/tmp", "/var/tmp", "/dev/shm"]  # nosec B108 - watch list, not file creation
    out, seen = [], set()
    for c in cand:
        s = str(c)
        if s not in seen and Path(s).exists():
            seen.add(s)
            out.append(s)
    return out
