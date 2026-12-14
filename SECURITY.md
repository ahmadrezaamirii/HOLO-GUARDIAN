# Security

## Scope and threat model
HOLO Guardian is a defensive, local-first endpoint agent. It is **not** an antivirus engine and not a sandbox.
Assumed attacker: a process or remote party that can influence data the agent reads (file names, command lines, log
lines, event-log fields, chat/Telegram text) but does not yet control the agent's host account.

## Design rules
1. **Fail closed.** Unknown mode -> `alert_only`. Only a real boolean `true` enables an `allow_*` flag. Privileged actions
   (quarantine, terminate, network block) need mode + flag + (confirm mode) a human approval.
2. **AI has no authority.** The AI vocabulary is none/alert/investigate/isolate_candidate. The chat assistant has read-only
   tools plus `propose_action`, which only creates a pending request. `/approve` is a human command and is not a tool.
3. **Untrusted input is data.** Tool results and telemetry are wrapped as untrusted and redacted before reaching a model.
4. **Least data out.** Cloud AI gets redacted data only; online reputation sends only a SHA-256 (off by default);
   files are never uploaded.
5. **Safe adapters.** Quarantine refuses symlinks/system paths and verifies hashes; process kill verifies PID + create time
   and never touches the agent, its ancestors or critical processes; network block refuses private/loopback/DNS/protected hosts.
6. **Secrets.** `config/secrets.env` (0600 / ACL on Windows), never in `config.yaml`; command lines are scrubbed before storage;
   the database and logs are 0600.
7. **Pending proposals expire** (`response.pending_ttl_hours`, default 24 h); Telegram backlog is discarded at start;
   only the configured admin chat id is served.
8. **Parsers are hardened:** Windows event XML with DTD/entities is rejected; malformed records are skipped.

## Self-integrity (v0.7)
`holo integrity` verifies the agent's own code/rules/launcher/deploy files against a baseline stored outside the project and
in the database; changes raise a high-severity alert. After a legitimate update run `holo integrity --accept`.
Hardening that makes this meaningful (recommended for servers):
```bash
sudo chown -R root:root /opt/holo-guardian && sudo chmod -R go-w /opt/holo-guardian   # code not writable by users
```
Run the agent as root from that location, keep `config/secrets.env` 0600. An attacker who already is root can still
defeat any self-check; the goal is to catch other accounts, malware and accidental edits, and to alert out-of-band.

## OWASP Top 10 for LLM applications – how it is addressed
| Risk | Mitigation |
|---|---|
| LLM01 Prompt injection | untrusted-data wrapping, format enforcement, model cannot approve, human gate, tests with hostile event text |
| LLM02 Sensitive information disclosure | `privacy.redact` on everything sent to a model, secrets scrubbed, home paths anonymised |
| LLM05 Improper output handling | model output is parsed as JSON only, tool names/arguments validated, unknown shapes rejected |
| LLM06 Excessive agency | read-only tools, `propose_action` only, allow-flags, TTL, audit log |
| LLM10 Unbounded consumption | per-minute call limit, circuit breaker, tool-step cap, input length cap |

## Known limits (please read)
* Windows and macOS code is tested with fixtures/mocks and CI matrix definitions, not on real machines by the author.
* No independent security audit or penetration test has been done. Do not rely on it as your only control.
* Polling misses short-lived processes unless auditd (Linux) / Sysmon (Windows) is configured; macOS has no unprivileged exec feed.
* A compromised host account can read `config/secrets.env` and the database.
* Free cloud models may log prompts; use a local model for sensitive environments.

## Reporting a vulnerability
Open a private security advisory with the maintainer (do not post exploits publicly). Include version, OS, steps.


## Reporting a vulnerability
Please report security problems privately by e-mail to **ahmadrezaamiricontact@gmail.com** (subject: `HOLO Guardian security`).
Do not open a public issue for a vulnerability. Include the version (`CHANGELOG.md` first heading), OS, and steps to reproduce.
This is a student/open-source project maintained on a best-effort basis: there is no SLA, bug bounty, or independent audit.

## Intended use
HOLO Guardian is a **defensive** monitoring tool for machines you own or administer. Do not run it, or the test files in
`TESTING.md`, on systems you have no authorisation for. It is not a replacement for an antivirus/EDR product.
