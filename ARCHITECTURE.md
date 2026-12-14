# Architecture

## Pipeline
```
collectors ─► fingerprint/dedup ─► correlation ─► score_event (rules)
          ─► FILE SCAN: local engines ─► signature ─► online hash reputation
          ─► AI analysis (optional, ≥ medium, redacted)
          ─► ResponseController + PolicyEngine (fail-closed)
          ─► incidents ─► throttled notifications
```
Everything works with the network and AI off.

## What is collected, per OS
| Source | Linux | macOS | Windows |
|---|---|---|---|
| Processes / network | psutil | psutil (root for all sockets) | psutil (admin for all) |
| Auth | auth.log / journald | unified log (sshd, sudo, su, authd) | Security 4625/4624/4720/4728/4732/4756 |
| Exec events (real-time) | auditd EXECVE | – | Sysmon event 1, Security 4688 |
| OS security alerts | – | XProtect / Gatekeeper / MRT | Defender 1116/1117/5001/5007/5010/5012, 1102, 104, 7045, 4698 |
| Persistence | cron, systemd, rc, profiles | LaunchAgents/Daemons, shell profiles | Run keys, Tasks, Startup folders |
| Posture | ufw/firewalld/iptables/nft | firewall, Gatekeeper, SIP, FileVault | Defender state, Windows Firewall |
| Files | watched dirs (Downloads, Desktop, temp; auto per OS), polling or watchdog | same | same |

## File scanning order (`guardian/scan.py`)
1. size/type gate (default 50 MB, executable/script/installer types)
2. ClamAV, YARA, Defender – any hit ⇒ `malicious`, **online step skipped** (no network traffic)
3. signature check – broken signature ⇒ `suspicious` (60)
4. reputation (if enabled) – VT ≥3 engines ⇒ malicious (80, 90 if ≥10 or MalwareBazaar), 1–2 ⇒ suspicious (55)
Results cached (SQLite, TTL), rate-limited (4/min, 450/day), circuit breaker after 3 failures. Failures are
reported as `error`, never as "clean".

## Countering threats
- `alert_only`: alert + incident only.
- `confirm`: a proposal is stored; `holo approve <id>` executes it, `holo deny <id>` drops it.
- `controlled`: executes automatically but only actions whose `allow_*` flag is true:
  quarantine file (SHA-256 metadata, restorable, refuses symlinks/system paths), terminate process (verifies PID+create time,
  never the agent/ancestors/critical processes), block endpoint (Linux iptables/nft, Windows netsh, macOS pf anchor
  `holo-guardian`; never private/loopback/DNS/protected hosts).
- The AI may only answer none/alert/investigate/isolate_candidate; it never picks commands.

## Storage & privacy
SQLite WAL (0600; ACL-hardened on Windows), secrets in `config/secrets.env` (0600), command lines scrubbed, AI input redacted.

## Operator chat (v0.5+)
```
Telegram admin chat ─┐
terminal `holo chat` ─┴─► ChatAgent.handle ─► /commands (direct)  |  free text ─► AI loop
                                                   AI loop: model -> {"tool","args"} -> ChatTools (read-only) -> redacted TOOL_RESULT -> model ... -> {"final"}
                                                   propose_action -> pending decision ─► human: /approve <id> ─► ResponseController (flags + TTL)
```
* Tolerant parser: accepts `{"tool":..}`, `{"name":..,"arguments":..}`, `{"status":{}}`, fenced JSON; unknown JSON is retried, never echoed.
* `overview` tool gives a one-call system picture for vague requests.
* Every operator message is logged (scrubbed) to `guardian.chat`.
