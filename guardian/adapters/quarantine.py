"""Reversible quarantine with metadata and path safety."""
import hashlib
import json
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path

from guardian.platform_utils import harden_path, os_name, quarantine_dir

PROTECTED_PREFIXES = ("/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/libexec", "/lib", "/lib64", "/etc",
                      "/boot", "/System", "/Library", "/private/etc", "/Applications/Utilities",
                      "C:\\Windows", "C:\\Program Files", "C:\\Program Files (x86)", "C:\\ProgramData\\Microsoft")


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_protected(p: Path) -> bool:
    s = str(p)
    if os_name() == "windows":  # NTFS is case-insensitive; C:\\WINDOWS\\x must not slip through
        s = s.lower()
        return any(s == pre.lower() or s.startswith(pre.lower().rstrip("\\/") + "\\") for pre in PROTECTED_PREFIXES)
    if os_name() == "darwin":  # default APFS volumes are case-insensitive too
        s = s.lower()
        return any(s == pre.lower() or s.startswith(pre.lower().rstrip("/") + "/") for pre in PROTECTED_PREFIXES)
    return any(s == pre or s.startswith(pre.rstrip("\\/") + os.sep) for pre in PROTECTED_PREFIXES)


def quarantine_file(path, reason="", quarantine_root=None, allow_system_paths=False):
    raw = Path(path)
    if raw.is_symlink():
        # Never follow a symlink: an attacker could point it at a legitimate system file.
        return {"ok": False, "message": "refusing to quarantine a symlink", "original_path": str(raw)}
    src = raw.resolve()
    if not src.is_file():
        return {"ok": False, "message": f"file not found or not regular: {path}", "original_path": str(src)}
    if _is_protected(src) and not allow_system_paths:
        return {"ok": False, "message": "refusing to quarantine a file in a protected system path "
                "(set response.allow_system_path_quarantine to override)", "original_path": str(src)}
    qdir = quarantine_dir(quarantine_root).resolve()
    if src == qdir or qdir in src.parents:
        return {"ok": False, "message": "refusing to quarantine a file already inside quarantine", "original_path": str(src)}
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    dest = qdir / f"{stamp}_{src.name}"
    try:
        st = src.stat()
        shutil.move(str(src), str(dest))
        digest = _sha256(dest)  # hash what is actually stored (no TOCTOU between hash and move)
        meta = {"original_path": str(src), "quarantined_path": str(dest), "sha256": digest, "size": st.st_size,
                "mode": st.st_mode & 0o7777, "reason": reason[:1000],
                "timestamp": datetime.now(timezone.utc).isoformat()}
        meta_path = dest.with_suffix(dest.suffix + ".holo-meta.json")
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        harden_path(dest)
        return {"ok": True, "message": f"quarantined → {dest}", "original_path": str(src),
                "quarantined_path": str(dest), "meta_path": str(meta_path), "sha256": digest}
    except Exception as e:
        return {"ok": False, "message": str(e), "original_path": str(src)}


def restore_quarantined(quarantined_path):
    qpath = Path(quarantined_path).resolve()
    meta_path = qpath.with_suffix(qpath.suffix + ".holo-meta.json")
    if not qpath.is_file() or not meta_path.is_file():
        return {"ok": False, "message": "quarantined file or metadata missing"}
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        original = Path(meta["original_path"]).resolve()
        if _is_protected(original):
            return {"ok": False, "message": "refusing to restore into a protected system path"}
        original.parent.mkdir(parents=True, exist_ok=True)
        if meta.get("sha256") and _sha256(qpath) != meta["sha256"]:
            return {"ok": False, "message": "quarantine hash mismatch; refusing restore"}
        if original.exists():
            return {"ok": False, "message": "original path already exists; refusing overwrite"}
        shutil.move(str(qpath), str(original))
        if meta.get("mode") is not None:
            try:
                os.chmod(original, int(meta["mode"]))
            except OSError:
                pass
        meta_path.unlink(missing_ok=True)
        return {"ok": True, "message": f"restored → {original}", "original_path": str(original)}
    except Exception as e:
        return {"ok": False, "message": str(e)}


def list_quarantine(quarantine_root=None):
    qdir = quarantine_dir(quarantine_root)
    items = []
    for m in sorted(qdir.glob("*.holo-meta.json")):
        try:
            items.append(json.loads(m.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            continue
    return items
