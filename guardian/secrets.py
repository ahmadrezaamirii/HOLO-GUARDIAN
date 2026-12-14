"""Persistent, permission-restricted secret store (config/secrets.env).

Secrets stay out of config.yaml. They are loaded into the process environment at
startup (existing real environment variables always win).
"""
from __future__ import annotations

import os
import re
from pathlib import Path

_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def default_path(config_path: str = "config/config.yaml") -> Path:
    return Path(config_path).resolve().parent / "secrets.env"


def _read(path: Path) -> dict:
    out: dict = {}
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip("'\"")
    except OSError:
        pass
    return out


def load_secrets(config_path: str = "config/config.yaml") -> list[str]:
    """Export stored secrets into os.environ (without overriding). Returns loaded names."""
    path = default_path(config_path)
    loaded = []
    for k, v in _read(path).items():
        if _NAME.match(k) and k not in os.environ:
            os.environ[k] = v
            loaded.append(k)
    return loaded


def set_secret(name: str, value: str, config_path: str = "config/config.yaml") -> Path:
    """Persist `name=value` (mode 0600) and export it to the current process."""
    if not _NAME.match(name):
        raise ValueError(f"invalid secret name: {name!r}")
    if "\n" in value or "\r" in value:
        raise ValueError("secret must be a single line")
    path = default_path(config_path)
    data = _read(path)
    data[name] = value
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("# HOLO Guardian secrets - keep private (chmod 600), never commit\n")
        for k, v in data.items():
            f.write(f"{k}='{v}'\n")
    os.replace(tmp, path)
    os.chmod(path, 0o600)
    os.environ[name] = value
    return path
