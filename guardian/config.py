from __future__ import annotations

import copy
import os
from pathlib import Path

import yaml

from guardian.platform_utils import default_extensions, default_watch_paths

MODES = ("alert_only", "confirm", "controlled")

DEFAULT = {
    "agent": {
        "name": "holo-guardian",
        "interval_seconds": 5,
        "mode": "alert_only",  # alert_only | confirm | controlled
        "db_path": "data/guardian.db",
        "retention_days": 14,
        "tool_check_interval_seconds": 300,
    },
    "ai": {
        "enabled": True,
        "provider": "none",  # none | ollama | openai | openrouter | openai_compatible
        "model": "qwen2.5:7b",
        "endpoint": "http://127.0.0.1:11434",
        "api_key_env": "HOLO_AI_API_KEY",
        "timeout_seconds": 30,
        "max_calls_per_minute": 10,
        "failure_threshold": 3,
        "cooldown_seconds": 300,
        "context_events": 6,
    },
    "telemetry": {
        "processes": True,
        "network": True,
        "auth_logs": True,
        "files": True,
        "security_tools": True,
        "persistence": True,
        "auditd": True,          # Linux: short-lived process visibility (needs deploy/audit-holo.rules)
        "os_alerts": True,       # Windows Event Log/Defender/Sysmon, macOS XProtect/Gatekeeper
        "realtime_fim": False,
        # "auto" = the usual drop zones of this OS (Downloads, Desktop, temp dirs, startup folders).
        # Add your own paths next to it:  ["auto", "~/Projects/incoming"]
        "watched_paths": ["auto"],
        "exclude_self": True,        # never scan the agent's own folder (its rules/tests contain detection strings)
        "exclude_paths": [],         # extra directories to skip (absolute or relative to the project)
        # "auto" = executable/script/installer types of this OS; extra entries are added to it.
        "file_extensions": ["auto"],
    },
    "detection": {
        "high_risk_score": 80,
        "medium_risk_score": 50,
        "baseline_learning": True,
        "baseline_min_observations": 20,
        "correlation_window_seconds": 120,
        "auth_window_seconds": 3600,
        "warmup_score": 0,
        "allow_list": {"process_names": [], "exe_paths": [], "remote_hosts": []},
    },
    "incidents": {"window_seconds": 600},
    "response": {
        "allow_network_block": False,
        "allow_process_terminate": False,
        "allow_quarantine": False,
        "quarantine_dir": None,
        "prefer_quarantine_on_malware": False,
        "allow_private_network_block": False,
        "allow_system_path_quarantine": False,
        # In `controlled` mode, may a high deterministic score alone (no AI confirmation) trigger kill/block?
        # Quarantine of scanner-confirmed malware never needs AI.
        "allow_autonomous_without_ai": False,
        "pending_ttl_hours": 24,
        "max_pending_proposals": 20,       # max concurrent pending_confirmation items (chat + confirm mode)
        "protected_hosts": [],
    },
    "malware_scan": {
        "enabled": True,
        "clamav": "auto",      # true = required (visible error if missing) | auto = use if installed | false
        "yara": "auto",
        "defender": "auto",    # Windows only: Microsoft Defender on-demand scan
        "signature_check": True,  # Authenticode (Windows) / codesign (macOS) trust signal
        "yara_rules_dir": "rules",
        "max_file_size_mb": 50,
        "timeout_seconds": 60,
        "yara_timeout_seconds": 20,
    },
    # ONLINE step (off by default). Only the SHA-256 of a file is sent, never the file itself.
    "reputation": {
        "enabled": False,
        "providers": ["virustotal"],   # virustotal | malwarebazaar
        "virustotal_key_env": "VT_API_KEY",
        "malwarebazaar_key_env": "MB_API_KEY",
        "timeout_seconds": 8,
        "min_engines": 3,
        "max_per_minute": 4,
        "max_per_day": 450,
    },
    "notify": {
        "desktop": True,
        "cooldown_seconds": 300,
        "max_per_minute": 6,
        "telegram": {
            "enabled": False,
            "bot_token": "",
            "bot_token_env": "HOLO_TELEGRAM_BOT_TOKEN",
            "chat_id": "",
            "timeout_seconds": 15,
            "proxy": "",          # e.g. socks5h://127.0.0.1:1080 or http://127.0.0.1:8080 if Telegram is blocked
            "interactive": True,  # free-text chat + /commands from the admin chat (needs `holo start`)
        },
    },
    "integrity": {
        "enabled": True,
        "interval_seconds": 60,
    },
    "chat": {
        "max_steps": 6,                 # tool calls per question
        "max_calls_per_minute": 30,
        "history_messages": 12,
        "scan_max_files": 25,
    },
}

# Presets for interactive AI setup
AI_PRESETS = {
    "ollama": {
        "provider": "ollama",
        "endpoint": "http://127.0.0.1:11434",
        "model": "qwen3.5:9b",
        "api_key_env": "HOLO_AI_API_KEY",
        "label": "Ollama local, free, private (8-12 GB RAM)  ->  ollama pull qwen3.5:9b",
    },
    "ollama_16gb": {
        "provider": "ollama",
        "endpoint": "http://127.0.0.1:11434",
        "model": "qwen3:14b",
        "api_key_env": "HOLO_AI_API_KEY",
        "label": "Ollama local, free, stronger (16 GB RAM)  ->  ollama pull qwen3:14b",
    },
    "openrouter_free": {
        "provider": "openrouter",
        "endpoint": "https://openrouter.ai/api/v1/chat/completions",
        "model": "openrouter/free",
        "api_key_env": "OPENROUTER_API_KEY",
        "label": "OpenRouter FREE router (free key, picks an available free model)",
    },
    "openai": {
        "provider": "openai",
        "endpoint": "https://api.openai.com/v1/chat/completions",
        "model": "gpt-4o-mini",
        "api_key_env": "OPENAI_API_KEY",
        "label": "OpenAI (ChatGPT API)",
    },
    "openrouter": {
        "provider": "openrouter",
        "endpoint": "https://openrouter.ai/api/v1/chat/completions",
        "model": "openai/gpt-4o-mini",
        "api_key_env": "OPENROUTER_API_KEY",
        "label": "OpenRouter (multi-model)",
    },
    "none": {
        "provider": "none",
        "endpoint": "",
        "model": "",
        "api_key_env": "HOLO_AI_API_KEY",
        "label": "Disabled (rules only)",
    },
}

_INTERNAL_KEYS = ("_base_dir", "_warnings", "_config_path")


class ConfigError(Exception):
    pass


def merge(a: dict, b: dict) -> dict:
    out = dict(a)
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = merge(out[k], v)
        else:
            out[k] = v
    return out


def _num(section: dict, key: str, lo: float, hi: float, default, warnings: list, cast=int):
    try:
        val = cast(section.get(key, default))
    except (TypeError, ValueError):
        warnings.append(f"invalid {key}={section.get(key)!r}; using {default}")
        section[key] = default
        return
    if not lo <= val <= hi:
        warnings.append(f"{key}={val} out of range [{lo},{hi}]; using {default}")
        val = default
    section[key] = val


def normalize(cfg: dict) -> dict:
    """Validate config. Unknown/invalid values always fall back to the SAFE default."""
    warnings: list[str] = []
    agent = cfg["agent"]
    mode = str(agent.get("mode", "alert_only")).strip().lower().replace("-", "_")
    if mode not in MODES:
        warnings.append(f"unknown agent.mode={agent.get('mode')!r}; falling back to alert_only")
        mode = "alert_only"
    agent["mode"] = mode
    _num(agent, "interval_seconds", 1, 86400, 5, warnings)
    _num(agent, "retention_days", 0, 3650, 14, warnings)
    _num(agent, "tool_check_interval_seconds", 5, 86400, 300, warnings)
    det = cfg["detection"]
    _num(det, "high_risk_score", 1, 100, 80, warnings, float)
    _num(det, "medium_risk_score", 1, 100, 50, warnings, float)
    if det["medium_risk_score"] > det["high_risk_score"]:
        warnings.append("medium_risk_score > high_risk_score; using 50/80")
        det["medium_risk_score"], det["high_risk_score"] = 50.0, 80.0
    _num(det, "correlation_window_seconds", 1, 86400, 120, warnings)
    _num(det, "auth_window_seconds", 10, 604800, 3600, warnings)
    for k in ("allow_network_block", "allow_process_terminate", "allow_quarantine",
              "prefer_quarantine_on_malware", "allow_private_network_block", "allow_system_path_quarantine",
              "allow_autonomous_without_ai"):
        cfg["response"][k] = cfg["response"].get(k, False) is True  # only a real boolean true enables
    cfg["reputation"]["enabled"] = cfg["reputation"].get("enabled", False) is True
    cfg["_warnings"] = warnings
    return cfg


def _resolve(base: Path, value):
    if value in (None, ""):
        return value
    p = Path(str(value)).expanduser()
    return str(p if p.is_absolute() else (base / p).resolve())


def resolve_paths(cfg: dict, base: Path) -> dict:
    """Make relative paths independent of the current working directory."""
    cfg["agent"]["db_path"] = _resolve(base, cfg["agent"].get("db_path"))
    cfg["malware_scan"]["yara_rules_dir"] = _resolve(base, cfg["malware_scan"].get("yara_rules_dir"))
    cfg["response"]["quarantine_dir"] = _resolve(base, cfg["response"].get("quarantine_dir"))
    paths: list = []
    for entry in cfg["telemetry"].get("watched_paths", []) or []:
        if str(entry).strip().lower() == "auto":
            paths.extend(default_watch_paths())
        else:
            paths.append(_resolve(base, entry))
    cfg["telemetry"]["watched_paths"] = list(dict.fromkeys(paths))
    exts: list = []
    for entry in cfg["telemetry"].get("file_extensions", []) or []:
        if str(entry).strip().lower() == "auto":
            exts.extend(default_extensions())
        else:
            e = str(entry).lower()
            exts.append(e if e.startswith(".") else "." + e)
    cfg["telemetry"]["file_extensions"] = list(dict.fromkeys(exts))
    cfg["_base_dir"] = str(base)
    return cfg


def load_config(path: str = "config/config.yaml", resolve: bool = True) -> dict:
    p = Path(path)
    cfg = copy.deepcopy(DEFAULT)
    warnings: list[str] = []
    if p.exists():
        try:
            data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        except (yaml.YAMLError, OSError) as exc:
            raise ConfigError(f"cannot read {p}: {exc}") from exc
        if not isinstance(data, dict):
            raise ConfigError(f"{p}: top level must be a mapping")
        cfg = merge(cfg, data)
    else:
        warnings.append(f"config file {p} not found; using defaults")
    for section in ("agent", "ai", "telemetry", "detection", "incidents", "response", "malware_scan", "notify", "reputation"):
        if not isinstance(cfg.get(section), dict):
            warnings.append(f"section {section!r} invalid; using defaults")
            cfg[section] = copy.deepcopy(DEFAULT[section])
    cfg = normalize(cfg)
    cfg["_warnings"] = warnings + cfg["_warnings"]
    cfg["_config_path"] = str(p)
    if resolve:
        base = p.resolve().parent.parent if p.name else Path.cwd()
        resolve_paths(cfg, base)
    return cfg


def save_config(cfg: dict, path: str = "config/config.yaml") -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    safe = copy.deepcopy(cfg)
    for k in _INTERNAL_KEYS:
        safe.pop(k, None)
    safe.get("ai", {}).pop("api_key", None)
    safe.get("notify", {}).get("telegram", {}).pop("bot_token", None)
    text = yaml.safe_dump(safe, default_flow_style=False, allow_unicode=True, sort_keys=False)
    tmp = p.with_suffix(p.suffix + ".tmp")  # atomic: never leave a half-written config
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, p)
    try:   # legitimate edits through `holo setting` must not look like tampering
        from guardian.integrity import refresh_config_baseline
        refresh_config_baseline(p.resolve().parent.parent, p)
    except Exception:  # noqa: BLE001, S110
        pass
