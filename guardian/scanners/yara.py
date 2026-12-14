from pathlib import Path

_CACHE: dict = {}  # rules_dir -> (signature, compiled rules)


def _compiled(yara, root: Path, rule_files):
    sig = tuple((str(p), p.stat().st_size, p.stat().st_mtime_ns) for p in rule_files)
    cached = _CACHE.get(str(root))
    if cached and cached[0] == sig:
        return cached[1]
    # YARA namespaces must be unique. Two rule files can legitimately share a
    # basename (for example, vendor/a/common.yar and local/common.yar).
    sources = {f"rule_{i}_{p.stem}": p.read_text(encoding="utf-8")
               for i, p in enumerate(rule_files)}
    rules = yara.compile(sources=sources)
    _CACHE[str(root)] = (sig, rules)
    return rules


def scan_with_yara(path: str, rules_dir: str, timeout: int = 20) -> dict:
    """Match YARA rules. Each match carries the rule's ``score`` meta (default 60) so heuristic
    rules are not treated like confirmed malware."""
    try:
        import yara
    except ImportError:
        return {"available": False, "clean": None, "scanner": "yara", "message": "yara-python not installed"}
    root = Path(rules_dir)
    rule_files = sorted(
        (p for pattern in ("*.yar", "*.yara") for p in root.rglob(pattern) if p.is_file() and not p.is_symlink()),
        key=lambda p: str(p.relative_to(root)),
    ) if root.is_dir() else []
    if not rule_files:
        return {"available": True, "clean": True, "scanner": "yara", "matches": []}
    try:
        rules = _compiled(yara, root, rule_files)
        matches = rules.match(path, timeout=timeout)
        details = []
        for m in matches:
            try:
                score = float((m.meta or {}).get("score", 60))
            except (TypeError, ValueError):
                score = 60.0
            details.append({"rule": m.rule, "score": score, "description": (m.meta or {}).get("description", "")})
        return {"available": True, "clean": not bool(matches), "scanner": "yara",
                "matches": [d["rule"] for d in details], "match_details": details,
                "max_score": max((d["score"] for d in details), default=0.0)}
    except Exception as exc:
        return {"available": True, "clean": None, "scanner": "yara", "error": str(exc)}
