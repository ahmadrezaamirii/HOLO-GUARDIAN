"""
Interactive settings menus (Hermes-style) for HOLO Guardian.
"""

from __future__ import annotations

import os


from guardian.config import AI_PRESETS, load_config, save_config
from guardian.ai import AIAnalyzer
from guardian.notify.telegram import TelegramNotifier
from guardian.secrets import set_secret


# ── helpers ────────────────────────────────────────────────────────────────

def _clear():
    import subprocess
    try:
        subprocess.run(["cmd", "/c", "cls"] if os.name == "nt" else ["clear"], check=False, timeout=5)
    except (OSError, subprocess.SubprocessError):
        print("\n" * 3)


def _pause(msg: str = "Press Enter to continue..."):
    try:
        input(msg)
    except EOFError:
        pass


def _ask(prompt: str, default: str | None = None) -> str:
    suffix = f" [{default}]" if default is not None else ""
    try:
        val = input(f"{prompt}{suffix}: ").strip()
    except EOFError:
        return default or ""
    return val if val else (default or "")


def _ask_secret(prompt: str) -> str:
    """Visible input on purpose: hidden getpass looked like 'nothing is typed' and broke pasting for users.
    The value is stored in config/secrets.env (0600) and only a masked form is echoed back."""
    val = _ask(f"{prompt} (paste it; it is visible while you type)")
    if val:
        print(f"  got {len(val)} characters: {val[:4]}…{val[-3:]}" if len(val) > 10 else f"  got {len(val)} characters")
    return val


def _yes(prompt: str, default: bool = True) -> bool:
    d = "Y/n" if default else "y/N"
    ans = _ask(f"{prompt} ({d})", "y" if default else "n").lower()
    if not ans:
        return default
    return ans in ("y", "yes", "1", "true")


def _menu(title: str, items: list[tuple[str, str]], footer: str = "0) Back") -> str:
    """
    items: list of (key, label). Returns selected key or "" for back.
    """
    print()
    print("=" * 52)
    print(f"  {title}")
    print("=" * 52)
    for key, label in items:
        print(f"  {key}) {label}")
    print(f"  {footer}")
    print("-" * 52)
    choice = _ask("Select")
    return choice


# ── AI settings wizard ─────────────────────────────────────────────────────

def wizard_ai(cfg: dict, config_path: str) -> None:
    ai = cfg.setdefault("ai", {})
    while True:
        current = ai.get("provider", "none")
        model = ai.get("model", "")
        enabled = ai.get("enabled", True)
        items = [
            ("1", f"Provider presets  (current: {current})"),
            ("2", f"Model name        (current: {model or '-'})"),
            ("3", f"Enable AI         (current: {enabled})"),
            ("4", "Set / update API key"),
            ("5", "Custom endpoint"),
            ("6", "Test connection"),
        ]
        choice = _menu("AI Settings", items)
        if choice in ("0", "b", "back", ""):
            break

        if choice == "1":
            presets = list(AI_PRESETS.items())
            pitems = [(str(i + 1), f"{v['label']}  [{k}]") for i, (k, v) in enumerate(presets)]
            pc = _menu("Choose AI provider", pitems)
            if pc.isdigit() and 1 <= int(pc) <= len(presets):
                key, preset = presets[int(pc) - 1]
                ai["provider"] = preset["provider"]
                ai["endpoint"] = preset["endpoint"]
                ai["model"] = preset["model"]
                ai["api_key_env"] = preset["api_key_env"]
                if key == "none":
                    ai["enabled"] = False
                else:
                    ai["enabled"] = True
                print(f"\n  ✓ Provider set to: {preset['label']}")
                if key in ("openai", "openrouter", "openrouter_free"):
                    print(f"  → API key env var: {preset['api_key_env']}")
                    if _yes("Set API key now?", True):
                        _set_api_key(ai, config_path)
                if key == "openrouter_free":
                    print("  Free key: https://openrouter.ai/keys  (no card needed). Free models are rate limited and may log prompts;")
                    print("  HOLO redacts secrets/paths before sending, but do not use cloud AI for data you cannot share.")
                    ai["fallback_models"] = []
                if key in ("ollama", "ollama_16gb"):
                    print(f"  Make sure the model is installed:  ollama pull {preset['model']}")
                if key in ("ollama", "ollama_16gb"):
                    custom_model = _ask("Ollama model name", preset["model"])
                    if custom_model:
                        ai["model"] = custom_model
                save_config(cfg, config_path)
                print("  ✓ Saved.")
            _pause()

        elif choice == "2":
            ai["model"] = _ask("Model name", ai.get("model") or "")
            save_config(cfg, config_path)
            print("  ✓ Saved.")
            _pause()

        elif choice == "3":
            ai["enabled"] = _yes("Enable AI analysis?", True)
            if not ai["enabled"]:
                ai["provider"] = "none"
            elif ai.get("provider", "none") == "none":
                print("  Note: provider is 'none' – pick one via 'Provider presets' to actually use AI.")
            save_config(cfg, config_path)
            print("  ✓ Saved.")
            _pause()

        elif choice == "4":
            _set_api_key(ai, config_path)
            save_config(cfg, config_path)
            print("  ✓ Saved.")
            _pause()

        elif choice == "5":
            ai["endpoint"] = _ask("Endpoint URL", ai.get("endpoint") or "")
            ai["provider"] = "openai_compatible"
            ai["enabled"] = True
            save_config(cfg, config_path)
            print("  ✓ Custom endpoint saved (provider=openai_compatible).")
            _pause()

        elif choice == "6":
            analyzer = AIAnalyzer(ai)
            ok, msg = analyzer.test_connection()
            print(f"\n  {'✓' if ok else '✗'} {msg}")
            _pause()


def _set_api_key(ai: dict, config_path: str) -> None:
    env_name = ai.get("api_key_env") or "HOLO_AI_API_KEY"
    print(f"\n  The key is stored in config/secrets.env (chmod 600) as {env_name};")
    print("  it is never written to config.yaml. A real environment variable always takes priority.")
    key = _ask_secret("Paste API key")
    if key:
        try:
            path = set_secret(env_name, key, config_path)
            print(f"  ✓ Key saved to {path}")
        except ValueError as exc:
            print(f"  ✗ {exc}")
    else:
        print("  (empty – unchanged)")


# ── Telegram wizard ────────────────────────────────────────────────────────

def wizard_telegram(cfg: dict, config_path: str) -> None:
    tg = cfg.setdefault("notify", {}).setdefault("telegram", {})
    while True:
        enabled = tg.get("enabled", False)
        token_set = "yes" if os.getenv(tg.get("bot_token_env", "HOLO_TELEGRAM_BOT_TOKEN")) or tg.get("bot_token") else "no"
        chat = tg.get("chat_id") or "-"
        items = [
            ("1", "Setup wizard (token → chat id → test)"),
            ("2", f"Enable / disable     (current: {enabled})"),
            ("3", f"Bot token            (set: {token_set})"),
            ("4", f"Admin chat id        (current: {chat})"),
            ("5", "Send test message"),
            ("6", f"Proxy (if Telegram is blocked)  (current: {tg.get('proxy') or '-'})"),
            ("7", f"Two-way chat from Telegram  (current: {tg.get('interactive', True)})"),
        ]
        choice = _menu("Telegram Settings", items)
        if choice in ("0", "b", "back", ""):
            break

        if choice == "1":
            print("\n  Create a bot with @BotFather if you don't have one.")
            print("  Then message your bot once, and get your chat id from @userinfobot.\n")
            token = _ask_secret("Bot token from @BotFather")
            if not token:
                print("  Cancelled.")
                _pause()
                continue
            if ":" not in token:
                print("  ✗ That does not look like a bot token (expected 123456:ABC...). Nothing saved.")
                _pause()
                continue
            set_secret(tg.get("bot_token_env", "HOLO_TELEGRAM_BOT_TOKEN"), token, config_path)
            chat_id = _ask("Your Telegram user/chat id (numeric)")
            if not chat_id:
                print("  Cancelled.")
                _pause()
                continue
            tg["chat_id"] = chat_id.strip()
            tg["enabled"] = True
            save_config(cfg, config_path)
            print("  ✓ Saved. Testing connection...")
            notifier = TelegramNotifier(tg)
            ok = notifier.send("🛡 HOLO Guardian connected successfully.")
            print(f"  {'✓ Test message sent.' if ok else '✗ Failed to send – check token/chat id.'}")
            _pause()

        elif choice == "2":
            tg["enabled"] = _yes("Enable Telegram notifications?", True)
            save_config(cfg, config_path)
            print("  ✓ Saved.")
            _pause()

        elif choice == "3":
            token = _ask_secret("Bot token")
            if token:
                set_secret(tg.get("bot_token_env", "HOLO_TELEGRAM_BOT_TOKEN"), token, config_path)
                save_config(cfg, config_path)
                print("  ✓ Saved.")
            _pause()

        elif choice == "4":
            tg["chat_id"] = _ask("Chat id", tg.get("chat_id") or "")
            save_config(cfg, config_path)
            print("  ✓ Saved.")
            _pause()

        elif choice == "6":
            tg["proxy"] = _ask("Proxy URL (e.g. socks5h://127.0.0.1:1080 or http://127.0.0.1:8080; empty = none)", tg.get("proxy") or "")
            save_config(cfg, config_path)
            print("  ✓ Saved. (SOCKS needs: pip install 'requests[socks]')")
            _pause()

        elif choice == "7":
            tg["interactive"] = _yes("Let the admin chat talk to the agent (free text + /commands)?", True)
            save_config(cfg, config_path)
            print("  ✓ Saved. Takes effect on the next `holo start`.")
            _pause()

        elif choice == "5":
            notifier = TelegramNotifier(tg)
            if not notifier.ready:
                print("  ✗ Telegram not configured / disabled.")
            else:
                ok = notifier.send("🛡 HOLO Guardian test message.")
                print(f"  {'✓ Sent.' if ok else '✗ Send failed.'}")
            _pause()


# ── Agent / response / notify other ────────────────────────────────────────

def wizard_mode(cfg: dict, config_path: str) -> None:
    agent = cfg.setdefault("agent", {})
    current = agent.get("mode", "alert_only")
    items = [
        ("1", "alert_only   – only log & notify (safest)"),
        ("2", "confirm      – propose actions, wait for human"),
        ("3", "controlled   – execute allow-listed actions"),
    ]
    choice = _menu(f"Agent Mode (current: {current})", items)
    mapping = {"1": "alert_only", "2": "confirm", "3": "controlled"}
    if choice == "3":
        print("\n  controlled mode lets the agent act on its own (only for actions enabled in 'Response safety flags').")
        if _ask("Type CONTROLLED to confirm").strip() != "CONTROLLED":
            print("  Cancelled.")
            _pause()
            return
    if choice in mapping:
        agent["mode"] = mapping[choice]
        save_config(cfg, config_path)
        print(f"  ✓ Mode → {agent['mode']}")
    _pause()


def wizard_response(cfg: dict, config_path: str) -> None:
    resp = cfg.setdefault("response", {})
    while True:
        items = [
            ("1", f"Allow quarantine file     ({resp.get('allow_quarantine')})"),
            ("2", f"Allow network block       ({resp.get('allow_network_block')})"),
            ("3", f"Allow process terminate   ({resp.get('allow_process_terminate')})"),
        ]
        choice = _menu("Response Flags (dangerous actions)", items)
        if choice in ("0", "b", "back", ""):
            break
        key_map = {
            "1": "allow_quarantine",
            "2": "allow_network_block",
            "3": "allow_process_terminate",
        }
        if choice in key_map:
            k = key_map[choice]
            resp[k] = _yes(f"Enable {k}?", False)
            save_config(cfg, config_path)
            print("  ✓ Saved.")
            _pause()


def wizard_desktop(cfg: dict, config_path: str) -> None:
    notify = cfg.setdefault("notify", {})
    notify["desktop"] = _yes("Enable desktop notifications?", True)
    save_config(cfg, config_path)
    print("  ✓ Saved.")
    _pause()


def wizard_interval(cfg: dict, config_path: str) -> None:
    agent = cfg.setdefault("agent", {})
    val = _ask("Scan interval seconds", str(agent.get("interval_seconds", 5)))
    try:
        agent["interval_seconds"] = max(1, int(val))
        save_config(cfg, config_path)
        print(f"  ✓ Interval → {agent['interval_seconds']}s")
    except ValueError:
        print("  ✗ Invalid number")
    _pause()


# ── Main settings hub ──────────────────────────────────────────────────────

def wizard_reputation(cfg: dict, config_path: str) -> None:
    rep = cfg.setdefault("reputation", {})
    while True:
        keyvt = bool(os.getenv(rep.get("virustotal_key_env", "VT_API_KEY")))
        keymb = bool(os.getenv(rep.get("malwarebazaar_key_env", "MB_API_KEY")))
        items = [("1", f"Enable / disable online reputation  [{'ON' if rep.get('enabled') else 'off'}]"),
                 ("2", f"Set VirusTotal API key              [{'set' if keyvt else 'not set'}]"),
                 ("3", f"Set MalwareBazaar Auth-Key           [{'set' if keymb else 'not set'}]"),
                 ("4", "Test connection")]
        choice = _menu("Online reputation (hash-only lookups)", items)
        if choice in ("0", "b", "back", ""):
            return
        if choice == "1":
            if not rep.get("enabled"):
                print("\n  Only the SHA-256 hash of a file is sent (never the file). It runs AFTER local scanning,")
                print("  and only for files local engines did not flag. Free VirusTotal keys allow ~4 lookups/min.")
            rep["enabled"] = not rep.get("enabled")
            provs = set(rep.get("providers") or [])
            provs.add("virustotal")
            rep["providers"] = sorted(provs)
            save_config(cfg, config_path)
        elif choice in ("2", "3"):
            env = rep.get("virustotal_key_env", "VT_API_KEY") if choice == "2" else rep.get("malwarebazaar_key_env", "MB_API_KEY")
            key = _ask_secret("Paste API key")
            if key:
                try:
                    print(f"  ✓ Saved to {set_secret(env, key, config_path)}")
                    if choice == "3":
                        rep["providers"] = sorted(set(rep.get("providers") or []) | {"malwarebazaar"})
                        save_config(cfg, config_path)
                except ValueError as exc:
                    print(f"  ✗ {exc}")
        elif choice == "4":
            from guardian.reputation import ReputationService
            print("  " + ("✓ " if (r := ReputationService(rep).test_connection())[0] else "✗ ") + r[1])
            _pause()


def run_settings(config_path: str = "config/config.yaml") -> None:
    cfg = load_config(config_path, resolve=False)
    while True:
        ai = cfg.get("ai", {})
        tg = cfg.get("notify", {}).get("telegram", {})
        items = [
            ("1", f"AI model / provider     [{ai.get('provider')} / {ai.get('model') or '-'}]"),
            ("2", f"Telegram                [enabled={tg.get('enabled')}]"),
            ("3", f"Agent mode              [{cfg.get('agent', {}).get('mode')}]"),
            ("4", "Response safety flags"),
            ("5", f"Desktop notifications   [{cfg.get('notify', {}).get('desktop')}]"),
            ("6", f"Scan interval           [{cfg.get('agent', {}).get('interval_seconds')}s]"),
            ("7", "Show full config summary"),
            ("8", f"Online reputation        [{'ON' if cfg.get('reputation', {}).get('enabled') else 'off'}]"),
        ]
        choice = _menu("HOLO Settings", items, footer="0) Exit settings")
        if choice in ("0", "b", "back", "q", "quit", "exit", ""):
            print("\n  Settings closed.\n")
            break
        if choice == "1":
            wizard_ai(cfg, config_path)
        elif choice == "2":
            wizard_telegram(cfg, config_path)
        elif choice == "3":
            wizard_mode(cfg, config_path)
        elif choice == "4":
            wizard_response(cfg, config_path)
        elif choice == "5":
            wizard_desktop(cfg, config_path)
        elif choice == "6":
            wizard_interval(cfg, config_path)
        elif choice == "7":
            _show_summary(cfg)
            _pause()
        elif choice == "8":
            wizard_reputation(cfg, config_path)
        cfg = load_config(config_path, resolve=False)  # reload after edits


def _show_summary(cfg: dict) -> None:
    print("\n--- Config summary ---")
    print(f"  mode      : {cfg.get('agent', {}).get('mode')}")
    print(f"  interval  : {cfg.get('agent', {}).get('interval_seconds')}s")
    ai = cfg.get("ai", {})
    print(f"  AI        : provider={ai.get('provider')} model={ai.get('model')} enabled={ai.get('enabled')}")
    print(f"  endpoint  : {ai.get('endpoint')}")
    tg = cfg.get("notify", {}).get("telegram", {})
    print(f"  Telegram  : enabled={tg.get('enabled')} chat_id={tg.get('chat_id') or '-'}")
    print(f"  Desktop   : {cfg.get('notify', {}).get('desktop')}")
    print(f"  Reputation: enabled={cfg.get('reputation', {}).get('enabled')} (hash-only)")
    resp = cfg.get("response", {})
    print(f"  response  : quarantine={resp.get('allow_quarantine')} "
          f"block={resp.get('allow_network_block')} kill={resp.get('allow_process_terminate')}")
    print("----------------------\n")
