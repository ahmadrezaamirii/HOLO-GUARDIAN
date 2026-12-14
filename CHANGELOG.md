# Changelog

## 0.9.2
- CI (second run): bandit findings fixed - SHA-1 used only to name a baseline file now passes `usedforsecurity=False` (B324, was High);
  `# nosec` reasons on constant-column SQL (B608) and DTD-rejected XML parsing (B314). ruff's `# noqa` is not seen by bandit, hence the
  separate markers. Windows self-skip test uses a portable absolute path.

## 0.9.1
- CI fixes from the first real GitHub run (Ubuntu passed; macOS and Windows failed): tests that exercise the Linux auth/auditd
  collectors now pin the platform; POSIX permission-bit assertions are skipped on Windows (there `harden_path` uses icacls);
  Windows-path variants for the protected-path and self-exclude tests. Product code unchanged except `# nosec` notes on three
  constant path/address lists that bandit flagged (B108/B104; nothing is created or bound there).

## 0.9.0 (publication candidate)
- Added MIT `LICENSE`, vulnerability-reporting contact and intended-use statement in `SECURITY.md`, license metadata in `pyproject.toml`.
- No behaviour change versus 0.8.1. Windows remains untested on real machines; run the GitHub CI matrix before a public release.

## 0.8.1
- Fix (seen on a real phone): the chat answered in English to Persian messages (model ignored the language tag, especially after tool
  results). Now: ambiguous Arabic-script text defaults to Persian; a language reminder is appended to every tool result; and if the
  final answer is not in the operator's non-Latin script, the model is asked once to rewrite it (original kept if that fails).
  4 new tests (173 total).

## 0.8.0 (release candidate)
- Docs only plus lint fixes: verified-status table (README), final report `REPORT-v0.8.0.md`, unused import and quoted annotation fixed.
- No behaviour change versus 0.7.2.

## 0.7.2
- Fix (found on a real Kali run): in `confirm` mode a high-score scanner hit (e.g. EICAR, score 90) produced NO pending proposal with the
  default config (`prefer_quarantine_on_malware: false`) - the branch swallowed the case, and a non-committal AI `isolate_candidate`
  also blocked it. Confirm mode now always proposes the matching action (human approval still required); `alert_only` never proposes.
  Regression tests added.

## 0.7.1
- Installer: `install.sh` (Linux/macOS; root-owned prefix, venv, global `holo`, systemd/launchd, --uninstall/--purge) and a rewritten
  `deploy/install-windows.ps1`. `HOLO_STATE_DIR` env var selects the integrity/state directory so service and CLI agree.
  `install.sh` was run on Linux only (no service, offline deps); macOS and Windows installers are untested.
- Installer units set PYTHONUNBUFFERED=1 (journal lines were delayed until the service stopped).
- Docs: `TESTING.md` (ordered acceptance checklist per OS).
- Fix (seen on a real Mac): routine XProtect log lines ("Added yara rules from XProtect.bundle") were reported as a score-55
  security alert. macOS alerts now require real protection events (malware/remediation/blocked launch/quarantine) and ignore
  routine rule-loading/scan-complete messages.
- `holo` now finds its config relative to the install dir, not the current directory (needed for a global `holo` command).

## 0.7.0 – self-integrity
- New `guardian/integrity.py`: SHA-256 manifest of the agent's own code, YARA rules, launcher, requirements and deploy files,
  verified at start and every 60 s (`integrity.interval_seconds`). Violations become a high-severity `integrity_violation`
  event (alert + Telegram), re-sent every 6 h while unresolved. `config.yaml` changes are tracked separately (medium).
- Trusted baseline lives in two places: a 0600 file OUTSIDE the project (per-user data dir) and a digest in the database;
  deleting, editing or re-writing either is detected. First run = trust-on-first-use.
- `holo integrity` (exit 1 on violation) and `holo integrity --accept` (after a legitimate update); shown in `holo status`
  and as a chat tool. `holo setting` refreshes the config baseline so normal edits do not alert.
- Chat: reply language now follows the operator's latest message (script detection + per-turn `[reply in X]` tag; the old prompt
  said "Persian if they write Persian", which made small models answer Persian to everything). Fixed command texts (/help, errors) stay English.
- 165 tests.

## 0.6.2
- Fix (seen on a real Mac): the agent's own source (YARA baseline rule text, test fixtures containing `curl ... | bash`)
  was scanned from ~/Desktop and reported as "malware" in auditd.py / test_*.py. The agent now skips its own folder
  (`telemetry.exclude_self`, default true) and any `telemetry.exclude_paths`. `holo scan <path>` is unaffected.

## 0.6.1

### Security / correctness
- **Chat `propose_action` respects agent mode**: in `alert_only` it refuses to create privileged pending decisions (policy bypass closed).
- **Cap on pending proposals** (`response.max_pending_proposals`, default 20) to prevent decision-queue flooding.
- **Quarantine TOCTOU**: proposals snapshot SHA-256; approve refuses if file content changed since proposal.
- **Auto-expire** stale `pending_confirmation` rows in hourly maintenance (`pending_ttl_hours`).
- **Privacy**: scrub `PGPASSWORD`, `AWS_SECRET_ACCESS_KEY`, common API key env vars, and expand `-p` clients (psql, mongo, …).
- **nftables** fallback for network block when ufw/iptables are absent.

### Tests
- 145 automated tests (was 140).

## 0.6.0 – hardening release
- Fix: chat echoed raw `{"status": {}}` when the model used a non-standard tool-call shape. The parser now accepts the common
  shapes, re-asks the model on unknown JSON and never shows raw JSON to the operator. Added `overview` tool and prompt examples.
- Security: pending proposals expire (24 h default); chat input capped; scrubbed audit log of operator messages;
  Windows event XML with DTD/entities rejected; malformed event records skipped instead of aborting a batch.
- Quality: lint clean (ruff E9,F,B,S), unused imports removed, `__all__` for package re-exports, `os.system` removed,
  CI workflow (3 OS x 3 Python, ruff, bandit, pip-audit), SECURITY.md. 140 tests.
## 0.5.0 – conversational agent
- `holo chat`, `holo ask`, `holo start --chat`, and two-way Telegram (free text + /commands) via an AI assistant with
  read-only tools (status, events, incidents, processes, connections, inspect_pid, file_info, scan_path, check_hash)
  and `propose_action` (creates a pending request only; `/approve <id>` is typed by the human, flags still apply).
- AI: free options (Ollama local qwen3.5:9b / qwen3:14b, OpenRouter `openrouter/free`), `fallback_models`,
  `<think>` stripping, Ollama "model not pulled" detection.
- Fix: bot token / API key prompt used hidden input (nothing visible) -> now visible, masked echo, format check.
- Fix: stale databases from older versions flooded `persistence` alerts on first run (versioned baseline key).
- Fix: an approval refused by an `allow_*` flag no longer consumes the pending proposal.
- Telegram: proxy option, long messages split, backlog drained at start, stranger chats ignored, doctor checks getMe.
- 128 tests.
## 0.4.0 – unified release
- Merged v0.3.1 and v0.3.1-dev2 (transaction rollback, auditd cursor, scan API) into one code base.
- Real cross-platform support: Windows event log, Sysmon, registry persistence, Defender scan/posture, Authenticode;
  macOS unified log, XProtect alerts, LaunchAgents, codesign, SIP/Gatekeeper/FileVault posture, pf blocking.
- Optional online hash-only reputation (VirusTotal / MalwareBazaar) after local scanning.
- `holo scan`, `holo selftest`, per-OS `holo doctor`; settings wizard for reputation.
- Fixes: auditd hex-arg decoding, 429 reported as unknown, `scan` with auto extensions, duplicate "all" scanner errors.
- High score without AI no longer yields autonomous action unless `allow_autonomous_without_ai`.
- 102 tests (mock/fixture based).
