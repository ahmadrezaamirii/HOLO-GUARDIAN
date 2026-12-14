# HOLO Guardian v0.9.0

Cross-platform (Linux · macOS · Windows) defensive endpoint-security agent. **Rules-first, policy-gated**: local
scanners and deterministic rules decide; an optional AI explains; a fail-closed policy engine decides what may happen.
Default mode is `alert_only` – nothing destructive happens unless you enable it.

See `ARCHITECTURE.md` for the full pipeline, `REPORT-v0.9.0.md` for the final report and verified status, `TESTING.md` for the acceptance checklist, `CHANGELOG.md` for changes.

## Install
**Quick (installed service):** Linux/macOS `sudo ./install.sh` · Windows (elevated PowerShell) `.\deploy\install-windows.ps1`. Then follow `TESTING.md`.
The manual venv steps below are for development/trying it out.

```bash
python3 -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp config/config.example.yaml config/config.yaml           # or just run: defaults are used
python holo doctor        # what can this OS/user actually monitor?
python holo selftest      # end-to-end EICAR test (needs ClamAV/YARA/Defender)
python holo once          # one collection cycle
python holo start         # continuous
```
Service files: `deploy/holo-guardian.service` (Linux), `deploy/com.holo.guardian.plist` (macOS),
`deploy/install-windows.ps1` (Windows scheduled task), `deploy/audit-holo.rules` (Linux auditd exec rule).

## Commands
`start [--chat] | chat | ask <q> | once | status | doctor | scan <path> [--all-types] [--no-online] [-v] | selftest | pending | approve <id> | deny <id> | incidents | quarantine [restore <path>] | setting`

## Talk to the agent (terminal and Telegram)
```bash
python3 holo setting          # AI -> pick a provider ; Telegram -> token, chat id (and proxy if blocked)
python3 holo chat             # terminal chat (works while `holo start` runs elsewhere)
python3 holo start --chat     # monitoring + chat in one window
python3 holo ask "is anything listening on a strange port?"
```
Telegram: after `holo setting` -> Telegram, run `holo start`; message your bot in free text or use
`/status /recent /incidents /pending /approve <id> /deny <id> /scan <path> /reset`.
* AI choices (free): **Ollama local** (`ollama pull qwen3.5:9b`, or `qwen3:14b` with 16 GB RAM) or the
  **OpenRouter FREE router** (`openrouter/free`, free key from openrouter.ai/keys). Any other OpenRouter model can be typed in.
* The assistant can only LOOK (processes, connections, events, files, hashes, scans) and PROPOSE actions.
  Only you can `/approve`; `response.allow_*` flags still apply and proposals expire after 24 h (`response.pending_ttl_hours`). Data sent to the model is redacted.
* Telegram only serves your admin chat id; messages sent while the agent was off are discarded.
* If Telegram is blocked: `holo setting` -> Telegram -> Proxy (socks5h://… needs `pip install "requests[socks]"`).

## Local scan first, then online (optional)
1. Local engines: ClamAV, YARA, Windows Defender (Windows) – nothing leaves the machine.
2. Code-signature check: Authenticode (Windows) / codesign (macOS).
3. Online hash reputation (VirusTotal / MalwareBazaar) – **off by default**, only the SHA-256 hash is sent, never the file,
   and only for files no local engine flagged. Enable via `holo setting` → 8, keys in `config/secrets.env`
   (`VT_API_KEY`, `MB_API_KEY`).
4. AI analysis (optional, Ollama local or cloud provider) – only for events ≥ medium score, on redacted data.

## Modes
`alert_only` (default) → `confirm` (proposes, you run `holo approve <id>`) → `controlled` (acts, only for actions whose
`response.allow_*` flag is a real `true`). Unknown mode = `alert_only`. A high score alone does not trigger an
autonomous action unless `response.allow_autonomous_without_ai: true`.

## Self-integrity
`python3 holo integrity` checks that the agent's own files were not tampered with (baseline stored outside the project).
After you update HOLO yourself: `python3 holo integrity --accept`.

## Verified status (what was really run)
| | Linux (Kali) | macOS 11 Intel | Windows |
|---|---|---|---|
| doctor / selftest (EICAR) | real run, ClamAV + YARA | real run, YARA (no ClamAV) | **never run** |
| service after install.sh / reboot | real run (systemd) | launchd loaded; reboot not re-verified here | **never run** |
| Telegram two-way chat + AI (OpenRouter) | real run | real run | not run |
| scanner hit -> pending -> /approve -> quarantine | real run | not run | not run |
| integrity alert on tampering | real run | status OK only | not run |
| offline local AI (Ollama) | not run (fake server only) | not possible (Ollama needs macOS 14+) | not run |
| pf / nft network blocking | not run | not run | not run |
Windows: unit tests with fixtures only; `deploy/install-windows.ps1` has never been executed.

## Honest limitations
- Windows code paths are tested with fixtures/mocks only. See the table above for what was run on real machines.
- Process polling (5 s) misses short-lived processes unless auditd (Linux) or Sysmon (Windows) is present;
  macOS has no unprivileged exec feed (Endpoint Security needs a signed system extension, not included).
- Not an EDR / antivirus replacement. A heuristic hit is evidence, not proof.
- Online reputation can only find files already known to the provider (unknown hash ≠ clean).

## Tests
`python -I -m pytest -q tests` (173 tests).

See `SECURITY.md` (threat model, OWASP LLM mapping) and `.github/workflows/ci.yml` (Linux/macOS/Windows test matrix, lint, bandit, pip-audit).

## License and contact
MIT (see `LICENSE`). Security reports: see `SECURITY.md` (ahmadrezaamiricontact@gmail.com).
