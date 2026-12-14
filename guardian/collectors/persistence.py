"""Read-only persistence inventory. First run establishes a baseline; later changes are events."""
import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path

from guardian.models import SecurityEvent
from guardian.platform_utils import os_name


def _now():
    return datetime.now(timezone.utc).isoformat()


def _digest(path):
    try:
        if path.is_file():
            h = hashlib.sha256()
            with path.open("rb") as f:
                h.update(f.read(1024 * 1024))
            return h.hexdigest()
        st = path.stat()
        return f"dir:{st.st_mtime_ns}"
    except OSError:
        return None


def persistence_roots():
    system = os_name()
    home = Path.home()
    if system == "linux":
        return [home / ".config/autostart", home / ".config/systemd/user", Path("/etc/systemd/system"),
                Path("/etc/cron.d"), Path("/etc/cron.daily"), Path("/etc/cron.hourly"), Path("/etc/cron.weekly"),
                Path("/var/spool/cron/crontabs"), Path("/etc/crontab"), Path("/etc/rc.local"), Path("/etc/init.d"),
                Path("/etc/profile.d"), Path("/etc/sudoers.d"), Path("/etc/ld.so.preload"),
                home / ".ssh/authorized_keys", home / ".bashrc", home / ".profile", home / ".bash_profile",
                home / ".zshrc", Path("/root/.ssh/authorized_keys")]
    if system == "darwin":
        return [home / "Library/LaunchAgents", Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons"),
                Path("/Library/StartupItems"), Path("/etc/periodic/daily"), Path("/usr/lib/cron/tabs"),
                Path("/etc/sudoers.d"), home / ".zshrc", home / ".zprofile", home / ".bash_profile",
                home / ".bashrc", home / ".ssh/authorized_keys"]
    if system == "windows":
        roots = []
        for env, tail in [("APPDATA", "Microsoft/Windows/Start Menu/Programs/Startup"),
                          ("PROGRAMDATA", "Microsoft/Windows/Start Menu/Programs/StartUp"),
                          ("SystemRoot", "System32/Tasks")]:  # user-created scheduled tasks live at the top level
            if os.environ.get(env):
                roots.append(Path(os.environ[env]) / tail)
        return roots
    return []


WIN_RUN_KEYS = [
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"),  # Shell / Userinit hijack
]
_WINLOGON_VALUES = {"shell", "userinit"}


def registry_entries() -> list[dict]:
    """Autostart registry values (Windows only). Read-only."""
    if os_name() != "windows":
        return []
    try:
        import winreg  # type: ignore[import-not-found]
    except ImportError:
        return []
    hives = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}
    out = []
    for hive, sub in WIN_RUN_KEYS:
        try:
            with winreg.OpenKey(hives[hive], sub) as key:
                i = 0
                while True:
                    try:
                        name, value, _t = winreg.EnumValue(key, i)
                    except OSError:
                        break
                    i += 1
                    if sub.endswith("Winlogon") and name.lower() not in _WINLOGON_VALUES:
                        continue
                    out.append({"path": f"{hive}\\{sub}::{name}", "value": str(value)[:500]})
        except OSError:
            continue
    return out


def collect_persistence(memory=None, roots=None):
    roots = persistence_roots() if roots is None else roots
    entries = []
    for root in roots:
        try:
            if root.is_file():
                entries.append(root)
            elif root.is_dir():
                entries.extend(sorted(root.iterdir())[:200])
        except (OSError, PermissionError):
            continue
    # The baseline flag is decided ONCE per run, and only counts as "initialized" if there was
    # something to inventory (an empty/unreadable first pass must not turn later entries into alerts).
    reg = registry_entries() if roots is None else []
    baseline_init = False
    if memory and (entries or reg):
        baseline_init = memory.observe_once("meta:persistence_baseline_v2", _now())
    events = []
    for p in entries:
        try:
            st = p.stat()
            digest = _digest(p)
            key = f"persist:{p.resolve()}:{st.st_size}:{st.st_mtime_ns}:{digest}"
            if memory and not memory.observe_once(key, _now()):
                continue
            data = {"path": str(p.resolve()), "kind": "file" if p.is_file() else "directory_entry", "size": st.st_size,
                    "mtime_ns": st.st_mtime_ns, "sha256": digest, "baseline_only": baseline_init}
            events.append(SecurityEvent("persistence", "persistence_observed", data=data,
                                        summary=f"Persistence entry changed/new: {p.name}"))
        except (OSError, PermissionError):
            continue
    for r in reg:
        key = "persist-reg:" + hashlib.sha256(f"{r['path']}={r['value']}".encode()).hexdigest()
        if memory and not memory.observe_once(key, _now()):
            continue
        events.append(SecurityEvent("persistence", "persistence_observed",
                                    data={"path": r["path"], "kind": "registry", "value": r["value"],
                                          "sha256": None, "baseline_only": baseline_init},
                                    summary=f"Persistence entry changed/new: {r['path'].split('::')[-1]}"))
    return events
