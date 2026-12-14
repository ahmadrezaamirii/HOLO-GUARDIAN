#!/usr/bin/env python3
"""
HOLO Guardian – Hermes-style CLI

Usage:
  holo                      interactive shell
  holo start | run          continuous monitoring
  holo start --chat         monitoring + terminal chat in the same window
  holo integrity [--accept] verify the agent's own files against a trusted baseline
  holo chat                 talk to the agent (AI assistant, read-only tools, approvals)
  holo ask <question>       one-shot question
  holo once                 single scan cycle
  holo status               show status
  holo doctor               check what this host/user can actually monitor
  holo scan <path> [...]    on-demand scan: local engines first, then online hash reputation
  holo selftest             end-to-end EICAR test of the whole detection pipeline
  holo pending              actions waiting for approval (confirm mode)
  holo approve <id>         execute a pending action (policy flags still apply)
  holo deny <id>            reject a pending action
  holo incidents [close ID] list / close incidents
  holo quarantine [restore PATH]
  holo setting              interactive settings
  holo help
"""
from __future__ import annotations

import argparse
import logging
import logging.handlers
import shlex
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from guardian.agent import GuardianAgent
from guardian.config import ConfigError, load_config
from guardian.db import Memory
from guardian.secrets import load_secrets
from guardian.settings_ui import run_settings

BANNER = r"""
  _   _  ___  _     ___
 | | | |/ _ \| |   / _ \   Guardian
 | |_| | | | | |  | | | |
 |  _  | |_| | |__| |_| |  local defensive AI agent
 |_| |_|\___/|_____\___/
"""


def _cfg_path(args) -> str:
    return getattr(args, "config", None) or "config/config.yaml"


def _setup_logging(cfg: dict) -> None:
    root = logging.getLogger("holo")
    if root.handlers:
        return
    root.setLevel(logging.INFO)
    err = logging.StreamHandler(sys.stderr)
    err.setLevel(logging.WARNING)
    err.setFormatter(logging.Formatter("[holo] %(levelname)s %(message)s"))
    root.addHandler(err)
    try:
        log_path = Path(cfg["agent"]["db_path"]).parent / "holo.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.handlers.RotatingFileHandler(log_path, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        root.addHandler(fh)
        from guardian.platform_utils import harden_path
        harden_path(log_path)
    except OSError:
        pass


def _load(config_path: str) -> dict:
    load_secrets(config_path)
    try:
        cfg = load_config(config_path)
    except ConfigError as exc:
        print(f"Config error: {exc}", file=sys.stderr)
        sys.exit(2)
    for w in cfg.get("_warnings", []):
        print(f"[config] {w}", file=sys.stderr)
    _setup_logging(cfg)
    return cfg


def cmd_start(cfg, memory, rest=None):
    """start [--chat]: monitor continuously. --chat also opens the terminal chat in this window."""
    agent = GuardianAgent(cfg, memory)
    if rest and "--chat" in rest:
        import threading

        from guardian.chat import repl
        t = threading.Thread(target=agent.run_forever, name="holo-monitor", daemon=True)
        t.start()
        try:
            repl(agent.chat)
        finally:
            agent.stop()
            t.join(10)
        return
    agent.run_forever()


def cmd_integrity(cfg, memory, rest=None):
    """integrity [--accept] [--yes]: verify the agent's own code/rules/config against the trusted baseline."""
    from pathlib import Path

    import guardian
    from guardian import integrity
    rest = rest or []
    base = Path(cfg.get("_base_dir") or ".")
    res = integrity.verify(base, memory, cfg.get("_config_path"), guardian.__version__)
    labels = {"ok": "✓ OK – no changes", "new_baseline": "✓ baseline created (first run, trust-on-first-use)",
              "violation": "✗ VIOLATION – the agent's files differ from the trusted baseline"}
    print(f"integrity: {labels[res['state']]}  ({res['files']} files tracked)")
    for key in ("modified", "added", "removed"):
        for f in res[key]:
            print(f"  {key:9} {f}")
    if res["config_changed"]:
        print("  config.yaml changed")
    for n in res["notes"]:
        print(f"  ! {n}")
    if "--accept" in rest and res["state"] == "violation":
        if "--yes" not in rest and input("Accept the CURRENT files as trusted? Only do this if YOU made/verified the changes. Type YES: ").strip() != "YES":
            print("Not accepted."); sys.exit(1)
        integrity.accept(base, memory, cfg.get("_config_path"), guardian.__version__)
        print("✓ New baseline saved.")
        return
    if res["state"] == "violation":
        print("If you just updated HOLO yourself, review the list and run: holo integrity --accept")
        sys.exit(1)


def cmd_chat(cfg, memory, rest=None):
    """chat: talk to the agent in the terminal (works while `holo start` runs elsewhere)."""
    from guardian.chat import ChatAgent, repl
    repl(ChatAgent(cfg, memory))


def cmd_ask(cfg, memory, rest=None):
    """ask <question | /command>: one-shot question to the assistant."""
    from guardian.chat import ChatAgent
    if not rest:
        print("usage: holo ask <question>"); sys.exit(2)
    print(ChatAgent(cfg, memory).handle(" ".join(rest), "cli"))


def cmd_once(cfg, memory, rest=None):
    agent = GuardianAgent(cfg, memory)
    try:
        results = agent.run_once()
    finally:
        if agent.watcher:
            agent.watcher.stop()
    print(f"Processed {len(results)} events")
    for event, _ai, action in results:
        if event.score > 0:
            print(f"  [{event.severity}] score={event.score:.0f} action={action} | {event.summary[:120]}")
    failed = {k: v for k, v in agent.health.items() if not v["ok"]}
    for name, h in failed.items():
        print(f"  ! collector '{name}' failed: {h['error']}")


def cmd_status(cfg, memory, rest=None):
    print("HOLO Guardian status")
    print(f"  mode          : {cfg.get('agent', {}).get('mode')}")
    print(f"  interval      : {cfg.get('agent', {}).get('interval_seconds')}s")
    ai = cfg.get("ai", {})
    print(f"  AI provider   : {ai.get('provider')}  model={ai.get('model')}  enabled={ai.get('enabled')}")
    tg = cfg.get("notify", {}).get("telegram", {})
    print(f"  Telegram      : enabled={tg.get('enabled')} chat_id={tg.get('chat_id') or '-'}")
    print(f"  Desktop notify: {cfg.get('notify', {}).get('desktop')}")
    print(f"  Reputation    : {'ON (hash-only)' if cfg.get('reputation', {}).get('enabled') else 'off (local-only)'}")
    print(f"  Watched paths : {len(cfg['telemetry'].get('watched_paths', []))}")
    print(f"  baseline      : {cfg.get('detection', {}).get('baseline_learning')}")
    try:
        from pathlib import Path

        import guardian
        from guardian import integrity
        r = integrity.verify(Path(cfg.get("_base_dir") or "."), memory, cfg.get("_config_path"), guardian.__version__)
        print(f"  integrity     : {'OK' if r['state'] != 'violation' else 'VIOLATION – run `holo integrity`'}")
    except Exception as exc:  # noqa: BLE001
        print(f"  integrity     : unavailable ({str(exc)[:60]})")
    print(f"  database      : {cfg.get('agent', {}).get('db_path')}")
    print(f"  pending acts  : {len(memory.list_decisions('pending_confirmation'))}")
    print(f"  open incidents: {len(memory.list_incidents('open'))}")
    recent = [e for e in memory.recent(200) if e["severity"] in ("medium", "high")][:5]
    print(f"  recent alerts : {len(recent)}")
    for e in recent:
        print(f"    - [{e['severity']}] {e['summary'][:80]}")


def cmd_doctor(cfg, memory, rest=None):
    """Tell the user what this host/user can ACTUALLY monitor (and what is silently blind)."""
    import platform

    from guardian.platform_utils import is_admin, os_name, run_cmd, which
    system = os_name()
    ok, warn, bad = "✓", "!", "✗"
    rows: list[tuple[str, str, str]] = []

    def add(mark, name, detail=""):
        rows.append((mark, name, detail))

    add(ok if sys.version_info >= (3, 10) else bad, "Python >= 3.10", sys.version.split()[0])
    add(ok, "platform", f"{platform.system()} {platform.release()} ({system})")
    add(ok if is_admin() else warn, "privileges", "elevated" if is_admin() else
        "not elevated: other users' sockets/processes, firewall actions and some logs are not visible")
    for w in cfg.get("_warnings", []):
        add(warn, "config", w)
    try:
        import psutil
        conns = psutil.net_connections(kind="inet")
        blind = sum(1 for c in conns if c.pid is None and c.status != "NONE")
        add(ok if not blind else warn, "network visibility",
            f"{len(conns)} sockets" + (f", {blind} without owning PID (run elevated)" if blind else ""))
    except Exception as exc:  # noqa: BLE001
        add(warn, "network visibility", f"{exc} (elevation needed on macOS/Windows)")

    # ── OS-specific telemetry ────────────────────────────────────────────
    if system == "linux":
        from guardian.collectors import auditd as audit_mod, auth as auth_mod
        auth_mod.collect_auth_events(None)
        st = auth_mod.LAST_STATUS
        add(ok if st["source"] else bad, "auth telemetry",
            st["source"] or f"NOT COLLECTING - {st['detail']} (add user to 'adm'/'systemd-journal' or run as root)")
        audit_mod.collect_audit_events(None)
        ast = audit_mod.LAST_STATUS
        if ast["source"]:
            rule = ""
            if which("auditctl") and is_admin():
                _c, out, _e = run_cmd(["auditctl", "-l"])
                rule = "" if "execve" in out else " - BUT no execve rule loaded: install deploy/audit-holo.rules"
            add(ok if not rule else warn, "auditd EXECVE", f"{ast['source']}{rule or ' - short-lived process detection active'}")
        else:
            add(warn, "auditd EXECVE", f"{ast['detail']}")
    elif system == "windows":
        c, _o, e = run_cmd(["wevtutil", "qe", "Security", "/c:1", "/f:xml"])
        add(ok if c == 0 else warn, "Security event log", "readable" if c == 0 else "NOT readable - run elevated (logons/4688 blind)")
        c, _o, e = run_cmd(["wevtutil", "gl", "Microsoft-Windows-Sysmon/Operational"])
        add(ok if c == 0 else warn, "Sysmon", "installed (short-lived process detection)" if c == 0 else
            "not installed - short-lived processes are only visible via 4688 if 'Audit Process Creation' is on")
    elif system == "darwin":
        c, _o, e = run_cmd(["log", "show", "--last", "1s", "--style", "ndjson"], timeout=20)
        add(ok if c == 0 else warn, "unified log", "readable" if c == 0 else f"not readable ({e.strip()[:80]})")
        add(warn, "short-lived processes", "polling only (macOS has no unprivileged exec feed; Endpoint Security needs a signed system extension)")

    # ── scanning engines (local first, online last) ──────────────────────
    from guardian.scanners.native import defender_path
    clam = which("clamdscan") or which("clamscan")
    add(ok if clam else warn, "ClamAV", clam or "not installed (Windows: Defender is used)" if system == "windows" else clam or "not installed")
    try:
        import yara  # noqa: F401
        n = len(list(Path(cfg["malware_scan"]["yara_rules_dir"]).rglob("*.yar*")))
        add(ok if n else warn, "YARA", f"{n} rule file(s)")
    except ImportError:
        add(warn, "YARA", "yara-python not installed (pip install yara-python)")
    if system == "windows":
        d = defender_path()
        add(ok if d else warn, "Defender scan", d or "MpCmdRun.exe not found")
    rep_cfg = cfg.get("reputation", {})
    if rep_cfg.get("enabled"):
        from guardian.reputation import ReputationService
        good, msg = ReputationService(rep_cfg, memory).test_connection()
        add(ok if good else bad, "online reputation", msg + " (hash-only lookups)")
    else:
        add(ok, "online reputation", "disabled (local-only scanning); enable with `holo setting` -> Online reputation")
    try:
        import watchdog  # noqa: F401
        add(ok, "watchdog", "installed" + (" (realtime_fim on)" if cfg["telemetry"].get("realtime_fim") else " (set telemetry.realtime_fim: true)"))
    except ImportError:
        add(warn, "watchdog", "not installed - realtime FIM unavailable")
    paths = cfg["telemetry"].get("watched_paths", [])
    add(ok if paths else bad, "watched paths", f"{len(paths)} path(s): " + ", ".join(paths[:4]) + (" ..." if len(paths) > 4 else ""))
    for p in paths:
        if not Path(p).exists():
            add(warn, "watched path", f"{p} does not exist - nothing is monitored there")
    fw = next((t for t in ("ufw", "iptables", "nft", "pfctl", "netsh") if which(t)), None)
    add(ok if fw else warn, "firewall tool", fw or "none found (network blocking unavailable)")
    ai = cfg.get("ai", {})
    if ai.get("provider") not in (None, "none", "") and ai.get("enabled"):
        from guardian.ai import AIAnalyzer
        good, msg = AIAnalyzer(ai).test_connection()
        add(ok if good else bad, "AI", msg)
    else:
        add(ok, "AI", "disabled (rules-only)")
    tg = cfg.get("notify", {}).get("telegram", {})
    if tg.get("enabled"):
        from guardian.notify.telegram import TelegramNotifier
        tn = TelegramNotifier(tg)
        if not tn.ready:
            add(bad, "Telegram", "enabled but token/chat_id missing")
        else:
            try:
                import requests as _rq
                r = _rq.get(f"{tn.api}/getMe", timeout=8, proxies=tn.proxies)
                add(ok if r.ok else bad, "Telegram", f"bot @{r.json().get('result', {}).get('username')} reachable; "
                    f"chat={'two-way' if tn.interactive else 'alerts only'}" if r.ok else f"HTTP {r.status_code} (bad token?)")
            except Exception as exc:  # noqa: BLE001
                add(warn, "Telegram", f"token set but api.telegram.org unreachable ({str(exc)[:60]}); set notify.telegram.proxy")
    db = Path(cfg["agent"]["db_path"])
    if system != "windows" and db.exists():
        mode = oct(db.stat().st_mode & 0o777)
        add(ok if mode == "0o600" else warn, "database", f"{db} (mode {mode})")
    else:
        add(ok, "database", str(db))
    add(ok if cfg["agent"]["mode"] == "alert_only" else warn, "agent mode", cfg["agent"]["mode"])
    for mark, name, detail in rows:
        print(f"  {mark} {name:<22} {detail}")
    if any(r[0] == bad for r in rows):
        sys.exit(1)


def _iter_files(targets, all_types: bool, exts: list, limit: int = 5000):
    import os
    n = 0
    for t in targets:
        root = Path(t).expanduser()
        if root.is_file():
            yield root; n += 1
            continue
        for dirpath, _dirs, files in os.walk(root, followlinks=False):
            for f in files:
                p = Path(dirpath, f)
                if p.is_symlink() or (not all_types and exts and p.suffix.lower() not in exts):
                    continue
                yield p
                n += 1
                if n >= limit:
                    return


def cmd_scan(cfg, memory, rest=None):
    """On-demand scan: local engines first, then (if enabled) online hash reputation. No daemon needed."""
    from guardian.reputation import ReputationService
    from guardian.scan import FileScanner
    args = list(rest or [])
    online = "--no-online" not in args
    all_types = "--all-types" in args
    verbose = "-v" in args or "--verbose" in args
    targets = [a for a in args if not a.startswith("-")]
    if not targets:
        print("usage: holo scan <file-or-folder> [...] [--all-types] [--no-online] [-v]\n"
              "  default: executable/script/installer types only; --all-types scans every file (<= size limit)")
        sys.exit(2)
    rep_cfg = dict(cfg.get("reputation", {}))
    if not online:
        rep_cfg["enabled"] = False
    scanner = FileScanner(cfg, memory, ReputationService(rep_cfg, memory))
    exts = cfg["telemetry"].get("file_extensions", [])
    if not exts or "auto" in [str(e).lower() for e in exts]:
        from guardian.platform_utils import default_extensions
        exts = [e for e in exts if str(e).lower() != "auto"] + list(default_extensions())
    total = bad = suspicious = errors = 0
    engines_seen: dict = {}
    for p in _iter_files(targets, all_types, exts):
        total += 1
        r = scanner.scan(str(p))
        for k, v in r["engines"].items():
            engines_seen.setdefault(k, set()).add("detected" if v.get("clean") is False else "ok" if v.get("clean") else "unavailable/error")
        line = f"{r['verdict']:<10} {p}"
        if r["verdict"] == "malicious":
            bad += 1
            line += "  <- " + ", ".join(sorted({d['scanner'] for d in r['detections']}))
        elif r["verdict"] == "suspicious":
            suspicious += 1
            line += "  <- " + ", ".join(sorted({d['scanner'] for d in r['detections']})) if r["detections"] else ""
        errors += len(r["errors"])
        if verbose or r["verdict"] != "clean" or r["errors"]:
            print(line)
            for e in r["errors"]:
                print(f"    ! {e['scanner']}: {e['error']}")
    if total == 0:
        print("No files matched (default scans executable/script/installer types only). Use --all-types.")
    print(f"\nScanned {total} file(s): {bad} malicious, {suspicious} suspicious, {errors} scan problem(s)")
    for k, v in sorted(engines_seen.items()):
        print(f"  engine {k}: {', '.join(sorted(v))}")
    if online:
        print("  online reputation: " + ("enabled (hash-only)" if rep_cfg.get("enabled") else "disabled"))
    if bad:
        sys.exit(1)


def cmd_selftest(cfg, memory, rest=None):
    """End-to-end check with the harmless EICAR test string (generated at runtime, never shipped in the archive)."""
    import tempfile

    from guardian.models import SecurityEvent
    from guardian.scan import FileScanner
    eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    with tempfile.TemporaryDirectory(prefix="holo-selftest-") as tmp:
        f = Path(tmp) / "eicar_test.com"
        try:
            f.write_text(eicar, encoding="ascii")
        except OSError as exc:
            print(f"✗ could not create the test file ({exc}). Real-time AV probably removed it - that is a good sign.")
            return
        if not f.exists():
            print("! the OS antivirus removed the test file immediately (real-time protection works). "
                  "Exclude a scratch folder temporarily to test HOLO's own pipeline.")
            return
        scanner = FileScanner(cfg, memory)
        r = scanner.scan(str(f))
        print(f"verdict: {r['verdict']}   scanned-by-local-engine: {r['scanned']}")
        for k, v in r["engines"].items():
            state = "DETECTED" if v.get("clean") is False else "clean" if v.get("clean") else "unavailable/error"
            print(f"  {k:<9} {state}")
        for e in r["errors"]:
            print(f"  ! {e['scanner']}: {e['error']}")
        from guardian.agent import GuardianAgent
        tcfg = {**cfg, "telemetry": {**cfg["telemetry"], "processes": False, "network": False, "files": False,
                                      "auth_logs": False, "security_tools": False, "persistence": False,
                                      "auditd": False, "os_alerts": False, "realtime_fim": False},
                "notify": {**cfg.get("notify", {}), "desktop": False, "telegram": {"enabled": False}}}
        tmp_mem = Memory(str(Path(tmp) / "selftest.db"))
        agent = GuardianAgent(tcfg, tmp_mem)
        sink: list = []
        from guardian.collectors.files import sha256_file
        st = f.stat()
        agent.process(SecurityEvent("filesystem", "file_observed", data={
            "path": str(f.resolve()), "size": st.st_size, "mtime_ns": st.st_mtime_ns, "sha256": sha256_file(f)}), sink)
        tmp_mem.close()
        kinds = [e.event_type for e, _a, _x in sink]
        print("pipeline events:", ", ".join(kinds) or "-")
        if "malware_detection" in kinds:
            print("✓ SELF-TEST PASSED: EICAR detected and turned into a malware_detection event")
        else:
            print("✗ SELF-TEST FAILED: no engine detected EICAR. Run `holo doctor` (install ClamAV/yara-python, "
                  "or on Windows enable Defender) or enable online reputation.")
            sys.exit(1)


def cmd_pending(cfg, memory, rest=None):
    rows = memory.list_decisions("pending_confirmation")
    if not rows:
        print("No pending actions.")
    for r in rows:
        ev = memory.get_event(r["event_id"]) or {}
        print(f"  #{r['id']}  {r['proposed']:<17} score={ev.get('score', 0):.0f}  {str(ev.get('summary', ''))[:90]}")
    if rows:
        print("Approve with: holo approve <id>   |   Reject with: holo deny <id>")


def cmd_approve(cfg, memory, rest=None):
    from guardian.response import ResponseController
    if not rest or not rest[0].isdigit():
        print("usage: holo approve <id>"); sys.exit(2)
    result = ResponseController(cfg, memory).execute_confirmed(int(rest[0]))
    print(("✓ " if result.get("ok") else "✗ ") + str(result.get("message")))
    if not result.get("ok"):
        sys.exit(1)


def cmd_deny(cfg, memory, rest=None):
    from guardian.response import ResponseController
    if not rest or not rest[0].isdigit():
        print("usage: holo deny <id>"); sys.exit(2)
    print("Rejected." if ResponseController(cfg, memory).deny(int(rest[0])) else "Nothing to reject (wrong id or not pending).")


def cmd_incidents(cfg, memory, rest=None):
    if rest and rest[0] == "close" and len(rest) > 1:
        print("Closed." if memory.close_incident(rest[1]) else "No such incident.")
        return
    rows = memory.list_incidents("open" if not (rest and rest[0] == "all") else None)
    if not rows:
        print("No incidents.")
    for i in rows:
        print(f"  {i['incident_id']} [{i['status']}] score={i['score']:.0f} events={i['event_count']} {i['entity']}\n      {i['title'][:110]}")


def cmd_quarantine(cfg, memory, rest=None):
    from guardian.adapters.quarantine import list_quarantine, restore_quarantined
    root = cfg.get("response", {}).get("quarantine_dir")
    if rest and rest[0] == "restore" and len(rest) > 1:
        r = restore_quarantined(rest[1])
        print(("✓ " if r["ok"] else "✗ ") + r["message"])
        return
    items = list_quarantine(root)
    if not items:
        print("Quarantine is empty.")
    for m in items:
        print(f"  {m['quarantined_path']}\n      from {m['original_path']}  sha256={m['sha256'][:16]}…  {m['timestamp']}")


def cmd_help():
    print(BANNER)
    print(__doc__)


COMMANDS = {
    "start": cmd_start, "integrity": cmd_integrity, "chat": cmd_chat, "ask": cmd_ask, "once": cmd_once, "status": cmd_status, "doctor": cmd_doctor, "scan": cmd_scan,
    "selftest": cmd_selftest, "pending": cmd_pending,
    "approve": cmd_approve, "deny": cmd_deny, "incidents": cmd_incidents, "quarantine": cmd_quarantine,
}
ALIASES = {"run": "start", "settings": "setting", "set": "setting", "config": "setting", "h": "help", "?": "help",
           "check": "doctor", "inc": "incidents", "talk": "chat"}


def _dispatch(cmd: str, rest: list, config_path: str) -> None:
    cfg = _load(config_path)
    memory = Memory(cfg.get("agent", {}).get("db_path", "data/guardian.db"))
    try:
        COMMANDS[cmd](cfg, memory, rest)
    finally:
        try:
            memory.close()
        except Exception:  # noqa: BLE001
            pass


def interactive_shell(config_path: str):
    print(BANNER)
    print("  Type 'help' for commands, 'setting' for setup, 'start' to monitor.\n")
    while True:
        try:
            line = input("holo> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nBye.")
            break
        if not line:
            continue
        try:
            parts = shlex.split(line)
        except ValueError as exc:
            print(f"parse error: {exc}")
            continue
        cmd = ALIASES.get(parts[0].lower(), parts[0].lower())
        if cmd in ("exit", "quit", "q"):
            print("Bye.")
            break
        if cmd == "help":
            cmd_help()
        elif cmd == "setting":
            run_settings(config_path)
        elif cmd in COMMANDS:
            try:
                _dispatch(cmd, parts[1:], config_path)
            except SystemExit:
                pass
        else:
            print(f"Unknown command: {cmd}. Type 'help'.")


def main(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(prog="holo", description="HOLO Guardian – local defensive security agent")
    parser.add_argument("command", nargs="?", default=None, help="start|chat|ask|once|status|doctor|scan|selftest|pending|approve|deny|incidents|quarantine|setting|help")
    parser.add_argument("rest", nargs=argparse.REMAINDER, help="arguments of the command")
    parser.add_argument("-c", "--config", default=None, help="path to config.yaml (default: <install dir>/config/config.yaml)")
    args = parser.parse_args(argv)
    if not args.config:   # independent of the current directory, so a global `holo` command works from anywhere
        args.config = str(Path(__file__).resolve().parent.parent / "config" / "config.yaml")

    cmd = ALIASES.get((args.command or "").lower(), (args.command or "").lower())
    if not cmd:
        interactive_shell(args.config)
        return
    if cmd == "help":
        cmd_help()
        return
    if cmd == "setting":
        run_settings(args.config)
        return
    if cmd not in COMMANDS:
        print(f"Unknown command: {args.command}")
        cmd_help()
        sys.exit(1)
    _dispatch(cmd, args.rest, args.config)


if __name__ == "__main__":
    main()
