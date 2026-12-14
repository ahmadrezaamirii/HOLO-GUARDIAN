"""Cross-platform read-only process/network/system telemetry."""
import os
import platform
import socket
import subprocess
from shutil import which
import psutil
from guardian.models import SecurityEvent


def collect_processes() -> list[SecurityEvent]:
    events = []
    pid_info = {}
    for p in psutil.process_iter(["pid","ppid","name","username","exe","create_time"]):
        try:
            pid_info[p.info["pid"]] = p.info
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    for p in psutil.process_iter(["pid","ppid","name","username","exe","cmdline","create_time","cwd"]):
        try:
            info = dict(p.info)
            ppid = info.get("ppid")
            parent = pid_info.get(ppid) or {}
            info["parent_name"] = parent.get("name", "")
            info["parent_exe"] = parent.get("exe", "")
            info["parent_create_time"] = parent.get("create_time")
            info["cmdline"] = info.get("cmdline") or []
            info["process_key"] = f"{info.get('pid')}:{info.get('create_time')}"
            events.append(SecurityEvent(source="system", event_type="process_observed", data=info,
                                        summary=f"Process observed: {info.get('name')}"))
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return events


def _addr(value):
    if not value:
        return None, None
    try:
        return value.ip, int(value.port)
    except AttributeError:
        try:
            return value[0], int(value[1])
        except Exception:
            return str(value), None


def collect_network() -> list[SecurityEvent]:
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return []
    events = []
    for c in connections:
        lip, lport = _addr(c.laddr)
        rip, rport = _addr(c.raddr)
        data = {"pid":c.pid,"status":c.status,"local_host":lip,"local_port":lport,
                "remote_host":rip,"remote_port":rport,"family":str(c.family),
                "protocol":"tcp" if c.type == socket.SOCK_STREAM else "udp"}
        remote = f"{rip}:{rport}" if rip and rport else rip
        local = f"{lip}:{lport}" if lip and lport else lip
        events.append(SecurityEvent(source="system", event_type="network_connection", data=data,
                                    summary=f"Network connection: {c.status} {remote or local}"))
    return events


def system_facts() -> dict:
    facts = {"platform":platform.platform(),"hostname":socket.gethostname(),
             "kernel":platform.release(),"python":platform.python_version()}
    try: facts["uid"] = os.getuid()
    except AttributeError: facts["uid"] = None
    try: facts["boot_time"] = psutil.boot_time()
    except Exception: pass
    return facts


def command_exists(name: str) -> bool:
    return which(name) is not None


def run_readonly_command(cmd: list[str], timeout: int = 8) -> dict:
    """Run a command without a shell. Returns {"error": ...} on timeout/exec failure."""
    try:
        from guardian.platform_utils import _creationflags
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False,
                           encoding="utf-8", errors="replace", creationflags=_creationflags())
        return {"returncode": p.returncode, "stdout": (p.stdout or "")[-8000:], "stderr": (p.stderr or "")[-4000:]}
    except subprocess.TimeoutExpired:
        return {"error": f"timed out after {timeout}s"}
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}
