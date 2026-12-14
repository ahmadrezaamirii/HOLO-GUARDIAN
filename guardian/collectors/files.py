"""Incremental file telemetry. Hashes only new/changed files (stat-first)."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

from guardian.models import SecurityEvent

MAX_FILES_PER_CYCLE = 200
MAX_HASH_BYTES = 50 * 1024 * 1024


def sha256_file(path: Path, max_bytes: int = MAX_HASH_BYTES) -> str | None:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            remaining = max_bytes
            while remaining > 0:
                chunk = f.read(min(1024 * 1024, remaining))
                if not chunk:
                    break
                h.update(chunk)
                remaining -= len(chunk)
        return h.hexdigest()
    except (OSError, PermissionError):
        return None


def _walk(root: Path, skip_dirs: set):
    """os.walk wrapper: never follows symlinks and survives unreadable directories."""
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=lambda e: None):
        dirnames[:] = [d for d in dirnames if str(Path(dirpath, d).resolve()) not in skip_dirs]
        for name in filenames:
            yield Path(dirpath, name)


def collect_files(paths: list, extensions: list, memory=None, skip_dirs=()) -> list[SecurityEvent]:
    allowed = {x.lower() if str(x).startswith(".") else f".{str(x).lower()}" for x in extensions}
    skip = {str(Path(s).resolve()) for s in skip_dirs if s}
    out, count = [], 0
    for raw in paths:
        if count >= MAX_FILES_PER_CYCLE:
            break
        root = Path(raw).expanduser()
        if not root.exists():
            continue
        for p in _walk(root, skip):
            if count >= MAX_FILES_PER_CYCLE:
                break
            try:
                # Symlinks are skipped: they can point at arbitrary system files, and the resulting
                # event path would later be handed to scanners / quarantine.
                if p.is_symlink() or not p.is_file() or (allowed and p.suffix.lower() not in allowed):
                    continue
                st = p.stat()
                resolved = str(p.resolve())
                stat_key = f"filestat:{resolved}:{st.st_size}:{st.st_mtime_ns}"
                # Hash before recording the observation. If the file is temporarily
                # unreadable, the next cycle must retry instead of silently skipping it.
                if memory and memory.has_observation(stat_key):
                    continue
                digest = sha256_file(p)
                if digest is None:
                    continue
                # Avoid associating a digest with stale metadata when a writer changes
                # the file during hashing.
                after = p.stat()
                if (after.st_size, after.st_mtime_ns) != (st.st_size, st.st_mtime_ns):
                    continue
                if memory and not memory.observe_once(stat_key, _ts()):
                    continue
                data = {"path": resolved, "size": st.st_size, "mtime": st.st_mtime, "mtime_ns": st.st_mtime_ns,
                        "sha256": digest, "hash_truncated": st.st_size > MAX_HASH_BYTES}
                out.append(SecurityEvent(source="filesystem", event_type="file_observed", data=data,
                                         summary=f"File changed/new: {p.name}"))
                count += 1
            except (OSError, PermissionError):
                continue
    return out


def _ts() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()
