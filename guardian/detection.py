"""Explainable endpoint detection: rules + contextual baseline + multi-event correlation."""
import ipaddress
import re

from guardian.models import SecurityEvent  # noqa: F401  (kept for API compatibility)

# Strong indicators: a single hit already deserves attention.
SUSPICIOUS_CMD = [
    re.compile(r"\bcurl\b.*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b", re.I),
    re.compile(r"\bwget\b.*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b", re.I),
    re.compile(r"\bbase64\b.*\|\s*(?:sh|bash)\b", re.I),
    re.compile(r"\b(?:nc|netcat|ncat)\b.*\s(?:-e|-c)\b", re.I),
    re.compile(r"/dev/tcp/", re.I),
    re.compile(r"\bbash\b.*-i\b.*>&", re.I),
    re.compile(r"\bchmod\b.*\+?[xs].*/(?:tmp|dev/shm|var/tmp)/", re.I),
    re.compile(r"\b(?:powershell|pwsh)\b.*(?:-enc\w*|-encodedcommand)\b", re.I),
    re.compile(r"\b(?:powershell|pwsh)\b.*(?:IEX|Invoke-Expression|DownloadString|DownloadFile|Net\.WebClient)", re.I),
    re.compile(r"\b(?:powershell|pwsh)\b.*-(?:w|windowstyle)\s+hidden", re.I),
    re.compile(r"Set-MpPreference\b.*-Disable(?:RealtimeMonitoring|BehaviorMonitoring|IOAVProtection)", re.I),
    re.compile(r"Add-MpPreference\b.*-ExclusionPath", re.I),
    # Windows living-off-the-land binaries used for download/execute/evasion
    re.compile(r"\bcertutil(?:\.exe)?\b.*(?:-urlcache|-verifyctl|-decode)", re.I),
    re.compile(r"\bmshta(?:\.exe)?\b.*(?:https?:|javascript:|vbscript:)", re.I),
    re.compile(r"\bregsvr32(?:\.exe)?\b.*(?:/i:https?|scrobj\.dll)", re.I),
    re.compile(r"\brundll32(?:\.exe)?\b.*(?:javascript:|mshtml|,\s*#\d+\s*$)", re.I),
    re.compile(r"\bbitsadmin(?:\.exe)?\b.*/transfer", re.I),
    re.compile(r"\bwmic(?:\.exe)?\b.*process\s+call\s+create", re.I),
    re.compile(r"\bvssadmin(?:\.exe)?\b.*delete\s+shadows", re.I),
    re.compile(r"\bwevtutil(?:\.exe)?\b\s+cl\b", re.I),
    re.compile(r"\bbcdedit(?:\.exe)?\b.*(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)", re.I),
    re.compile(r"\bnet(?:1)?(?:\.exe)?\s+user\b.*\s/add\b", re.I),
    re.compile(r"\breg(?:\.exe)?\s+add\b.*\\CurrentVersion\\Run", re.I),
    # macOS
    re.compile(r"\bosascript\b.*do shell script.*(?:curl|wget|bash|sh\b)", re.I),
    re.compile(r"\bxattr\b.*-[a-z]*d[a-z]*\s+com\.apple\.quarantine", re.I),
    re.compile(r"\bspctl\b.*--master-disable", re.I),
    re.compile(r"\bsecurity\b\s+(?:dump-keychain|find-generic-password.*-w|find-internet-password.*-w)", re.I),
    re.compile(r"\bdscl\b.*-create\b.*\b(?:admin|UniqueID\s+0)\b", re.I),
    # Linux
    re.compile(r"\bLD_PRELOAD=\S*(?:/tmp|/dev/shm|/var/tmp)", re.I),
    re.compile(r"\bchmod\b\s+(?:-R\s+)?[0-7]?777\s+/(?:etc|bin|usr)", re.I),
]
# Weak indicators: common in normal administration, so they add only a little evidence.
WEAK_CMD = [
    re.compile(r"\bcrontab\b.*\s-e\b", re.I),
    re.compile(r"\bsystemctl\b.*\benable\b", re.I),
    re.compile(r"\b(?:nc|netcat|ncat)\b.*\s-l\b", re.I),
    re.compile(r"\bschtasks(?:\.exe)?\b.*\s/create\b", re.I),
    re.compile(r"\blaunchctl\b\s+(?:load|bootstrap)", re.I),
    re.compile(r"\bsc(?:\.exe)?\s+create\b", re.I),
    re.compile(r"\bnetsh\b.*\b(?:advfirewall|firewall)\b.*\b(?:add|set)\b", re.I),
]
OFFICE_AND_SCRIPT_HOSTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "acrord32.exe",
                           "msaccess.exe", "mshta.exe", "wscript.exe", "cscript.exe", "wmiprvse.exe",
                           "microsoft word", "microsoft excel", "microsoft powerpoint", "preview"}
SUSPICIOUS_PROCESS_NAMES = {"mimikatz", "procdump", "psexec", "psexec64", "paexec", "winexe", "nc", "ncat", "netcat",
                            "socat", "msfvenom", "meterpreter", "rubeus", "lazagne", "sharphound", "bloodhound",
                            "chisel", "ngrok", "xmrig", "cobaltstrike", "beacon"}
SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "fish", "cmd.exe", "powershell.exe", "pwsh", "pwsh.exe", "osascript"}
NETWORK_SERVICES = {"nginx", "apache2", "httpd", "php-fpm", "php-fpm8", "tomcat", "java", "node", "uwsgi",
                    "gunicorn", "mysqld", "postgres", "redis-server", "w3wp.exe"}
TEMP_PATHS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/private/tmp/", "/private/var/tmp/", "/users/shared/")  # nosec B108 - names paths to flag, creates nothing
WIN_TEMP_MARKERS = ("\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\users\\public\\",
                    "\\appdata\\roaming\\", "\\programdata\\")
RISKY_FILE_EXT = (".sh", ".py", ".elf", ".bin", ".out", ".so", ".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".vbe",
                  ".js", ".jse", ".hta", ".scr", ".lnk", ".jar", ".msi", ".com", ".wsf", ".command", ".pkg", ".dmg",
                  ".dylib", ".scpt", ".appimage")
SYSTEM_BIN_PATHS = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/")
COMMON_LISTEN_PORTS = (3000, 5000, 8000, 8080, 8443)
WILDCARD_HOSTS = ("0.0.0.0", "::", "")  # nosec B104 - matches listeners, binds nothing


def _severity(score, cfg=None):
    cfg = cfg or {}
    high = float(cfg.get("high_risk_score", 80))
    med = float(cfg.get("medium_risk_score", 50))
    if score >= high:
        return "high"
    if score >= med:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def _is_public(host):
    if not host:
        return False
    try:
        return not ipaddress.ip_address(host).is_private
    except ValueError:
        return True


def _in_temp(path: str) -> bool:
    low = (path or "").lower()
    if any(p in low for p in TEMP_PATHS):
        return True
    return any(m in low for m in WIN_TEMP_MARKERS)


def _basename(name: str) -> str:
    n = (name or "").lower()
    return n[:-4] if n.endswith(".exe") else n


def baseline_key(event):
    d = event.data or {}
    et = event.event_type
    if et in ("process_observed", "process_exec"):
        # Full executable path (not just the basename): malware named like a system binary
        # in another directory must not inherit that binary's baseline.
        return f"process:{d.get('name', '')}:{d.get('exe') or ''}"
    if et == "network_connection":
        host, port, status = d.get("remote_host"), d.get("remote_port"), d.get("status")
        if not host or not port:
            return None
        return f"net:{host}:{port}:{status}"
    if et == "file_observed":
        sha = d.get("sha256")
        return f"file:{sha}" if sha else None
    return None


def _allow_listed(event, allow):
    if not allow:
        return False
    d = event.data or {}
    if event.event_type in ("process_observed", "process_exec"):
        return (d.get("name") in (allow.get("process_names") or [])) or (d.get("exe") in (allow.get("exe_paths") or []))
    if event.event_type == "network_connection":
        return d.get("remote_host") in (allow.get("remote_hosts") or [])
    return False


def score_event(event, memory=None, detection_cfg=None, correlation=None):
    cfg = detection_cfg or {}
    min_obs = int(cfg.get("baseline_min_observations", 20))
    use_baseline = bool(cfg.get("baseline_learning", True))
    score = float(event.score or 0)
    reasons = []
    d = event.data or {}
    allow_listed = _allow_listed(event, cfg.get("allow_list"))

    if event.event_type == "auth_log_line":
        line = d.get("line", "")
        lower = line.lower()
        if "failed password" in lower or "authentication failure" in lower:
            score += 30
            reasons.append("failed authentication")
            ip_match = re.search(r"\bfrom\s+([0-9a-fA-F:.]+)", line)
            user_match = re.search(r"(?:invalid user|for|user)\s+(?!invalid\b)(\S+)", line, re.I)
            if memory and ip_match:
                ip = ip_match.group(1)
                count = memory.record_auth_failure(ip, user_match.group(1) if user_match else None, event.timestamp,
                                                   int(cfg.get("auth_window_seconds", 3600)))
                if count >= 5:
                    score += 25
                    reasons.append(f"repeated auth failures from {ip} (n={count})")
                elif count >= 3:
                    score += 15
                    reasons.append(f"multiple auth failures from {ip}")
        if "invalid user" in lower:
            score += 20
            reasons.append("invalid-user authentication attempt")
        if re.search(r"accepted (?:password|keyboard-interactive).* for root\b", lower):
            score += 25
            reasons.append("root login over SSH with password")

    elif event.event_type in ("process_observed", "process_exec") and not allow_listed:
        cmd = " ".join(d.get("cmdline") or [])
        name = (d.get("name") or "").lower()
        exe = d.get("exe") or ""
        base = _basename(name)
        user = str(d.get("username") or "")
        if any(p.search(cmd) for p in SUSPICIOUS_CMD):
            score += 55
            reasons.append("suspicious command pattern")
        elif any(p.search(cmd) for p in WEAK_CMD):
            score += 15
            reasons.append("administrative command that is often abused")
        if base in SUSPICIOUS_PROCESS_NAMES:
            score += 40
            reasons.append(f"known suspicious process name: {name}")
        if _in_temp(exe):
            score += 25
            reasons.append("process executable in temporary/world-writable path")
        parent = (d.get("parent_name") or "").lower()
        if parent in OFFICE_AND_SCRIPT_HOSTS and name in SHELLS | {"wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe"}:
            score += 45
            reasons.append(f"script/shell spawned by document or script host {parent}")
        if parent in NETWORK_SERVICES and name in SHELLS:
            score += 40
            reasons.append(f"shell spawned by network-facing service {parent}")
        if user in ("root", "0") and score > 20:
            score += 10
            reasons.append("elevated privileges + suspicious indicators")
        if parent in ("sshd", "cron", "systemd") and score >= 30:
            score += 15
            reasons.append(f"suspicious process spawned by {parent}")

    elif event.event_type == "network_connection" and not allow_listed:
        status, host = d.get("status"), d.get("remote_host")
        if status == "LISTEN":
            score += 3
            reasons.append("listening socket observed")
            try:
                lport = int(d.get("local_port") or 0)  # the *local* port is what a listener exposes
            except (TypeError, ValueError):
                lport = 0
            if lport >= 1024 and lport not in COMMON_LISTEN_PORTS:
                score += 5
                reasons.append(f"uncommon listening port {lport}")
                if (d.get("local_host") or "") in WILDCARD_HOSTS:
                    score += 5
                    reasons.append("uncommon port exposed on all interfaces")
        elif status == "ESTABLISHED" and host:
            if _is_public(host):  # interesting only in correlation
                score += 1

    elif event.event_type == "file_observed":
        path = d.get("path") or ""
        low = path.lower()
        size = int(d.get("size") or 0)
        if _in_temp(path):
            score += 15
            reasons.append("file in temporary/world-writable path")
            if low.endswith(RISKY_FILE_EXT):
                score += 20
                reasons.append("executable/script in risky location")
        if 0 < size < 200 and low.endswith((".sh", ".py", ".ps1", ".bat")):
            score += 10
            reasons.append("tiny script (possible dropper)")
        if any(path.startswith(p) for p in SYSTEM_BIN_PATHS):
            score += 12
            reasons.append("file under system binary path")

    elif event.event_type == "integrity_violation":
        score += float(d.get("base_score", 95))
        reasons.append(str(d.get("message") or "agent integrity violation")[:200])

    elif event.event_type == "os_security_alert":
        score += float(d.get("base_score", 40))
        reasons.append(str(d.get("message") or d.get("kind") or "OS security alert")[:160])

    elif event.event_type == "malware_detection":
        score = max(score, float(d.get("min_score", 90)))
        reasons.append("security scanner reported malware or malicious indicator")

    elif event.event_type == "persistence_observed":
        if not d.get("baseline_only"):
            score += 35
            reasons.append("new or changed persistence entry")

    elif event.event_type == "security_tool_status":
        if d.get("status") == "not_found":
            score += 5
            reasons.append(f"security tool unavailable: {d.get('tool')}")
        elif d.get("status") == "disabled":
            # Disabling protection is a classic defence-evasion step.
            critical = d.get("tool") in ("defender", "gatekeeper", "sip", "macos_firewall", "windows_firewall")
            score += 45 if critical and d.get("tool") == "defender" else 30
            reasons.append(f"protection disabled: {d.get('tool')} {d.get('detail') or ''}".strip())
        elif d.get("error") or d.get("status") == "error" or d.get("returncode", 0) not in (0, None):
            score += 15
            reasons.append(f"security tool issue: {d.get('tool')} {d.get('detail') or ''}".strip())

    if use_baseline and memory is not None and not allow_listed:
        key = baseline_key(event)
        if key:
            previous = memory.baseline_count(key)
            memory.baseline_observe(key, event.timestamp, event.data)
            if previous == 0:
                # First-seen is evidence, not a verdict. Avoid penalizing every polling cycle.
                if event.event_type == "process_observed":
                    score += 10
                    reasons.append("first-seen process identity")
                elif event.event_type == "network_connection" and _is_public(d.get("remote_host")):
                    score += 8
                    reasons.append("first-seen public network endpoint")
                elif event.event_type == "file_observed":
                    score += 10
                    reasons.append("first-seen file hash")
            elif previous < min_obs and event.event_type == "process_observed" and cfg.get("warmup_score", 0):
                score += float(cfg.get("warmup_score", 0))
                reasons.append("baseline still warming up")

    if correlation:
        cscore, creasons = correlation
        score += cscore
        reasons.extend(creasons)

    event.score = min(max(score, 0), 100)
    event.severity = _severity(event.score, cfg)
    if reasons:
        event.summary = (event.summary + " | " + "; ".join(dict.fromkeys(reasons))).strip(" |")
    return event
