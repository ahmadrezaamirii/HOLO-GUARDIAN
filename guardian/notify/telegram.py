"""Telegram notifier + two-way operator channel.

* Only the configured admin chat id is ever served; every other chat is ignored.
* ``drain()`` discards messages that arrived while the agent was off, so an old "/approve 3" can never run late.
* Optional ``proxy`` (socks5h://… / http://…) for networks where api.telegram.org is blocked.
"""
from __future__ import annotations

import os

import requests

from guardian.privacy import scrub_string

CHUNK = 3900


def split_message(text: str, size: int = CHUNK) -> list[str]:
    text = text or ""
    out = []
    while len(text) > size:
        cut = text.rfind("\n", 0, size)
        cut = cut if cut > size // 2 else size
        out.append(text[:cut])
        text = text[cut:].lstrip("\n")
    out.append(text)
    return [c for c in out if c.strip()] or ["(empty)"]


class TelegramNotifier:
    def __init__(self, cfg, getter=None, poster=None):
        self.cfg = cfg or {}
        self.enabled = bool(self.cfg.get("enabled", False))
        self.token = (os.getenv(self.cfg.get("bot_token_env", "HOLO_TELEGRAM_BOT_TOKEN")) or self.cfg.get("bot_token") or "").strip()
        self.chat_id = str(self.cfg.get("chat_id") or "").strip()
        self.api = f"https://api.telegram.org/bot{self.token}" if self.token else ""
        self.timeout = int(self.cfg.get("timeout_seconds", 15))
        proxy = (self.cfg.get("proxy") or "").strip()
        self.proxies = {"http": proxy, "https": proxy} if proxy else None
        self.interactive = self.cfg.get("interactive", True) is not False
        self._get = getter or requests.get
        self._post = poster or requests.post
        self._offset = 0
        self.last_error: str | None = None

    @property
    def ready(self):
        return bool(self.enabled and self.token and self.chat_id)

    # ── sending ──────────────────────────────────────────────────────────
    def send(self, text, parse_mode=None):
        if not self.ready:
            return False
        ok_all = True
        for chunk in split_message(text):
            payload = {"chat_id": self.chat_id, "text": chunk, "disable_web_page_preview": True}
            if parse_mode:
                payload["parse_mode"] = parse_mode
            try:
                r = self._post(f"{self.api}/sendMessage", json=payload, timeout=self.timeout, proxies=self.proxies)
                if not r.ok:
                    self.last_error = f"sendMessage HTTP {r.status_code}"
                ok_all = ok_all and r.ok
            except Exception as exc:  # noqa: BLE001
                self.last_error = str(exc)[:200]
                ok_all = False
        return ok_all

    def typing(self):
        try:
            self._post(f"{self.api}/sendChatAction", json={"chat_id": self.chat_id, "action": "typing"},
                       timeout=5, proxies=self.proxies)
        except Exception:  # noqa: BLE001
            pass

    def notify_event(self, event, action, ai_result=None):
        if not self.ready:
            return False
        lines = [f"🛡 HOLO Guardian — {event.severity.upper()}", f"Score: {event.score:.0f}", f"Action: {action}",
                 f"Type: {event.event_type}", f"Summary: {scrub_string(event.summary)[:300]}"]
        if ai_result:
            lines.append(f"AI: {ai_result.get('risk')} conf={ai_result.get('confidence', 0):.2f} "
                         f"{scrub_string(str(ai_result.get('explanation', '')))[:180]}")
        return self.send("\n".join(lines))

    # ── receiving ────────────────────────────────────────────────────────
    def _updates(self, timeout: int):
        r = self._get(f"{self.api}/getUpdates", params={"offset": self._offset, "timeout": timeout},
                      timeout=self.timeout + timeout, proxies=self.proxies)
        if r.status_code == 409:
            raise RuntimeError("Telegram 409: another getUpdates consumer or a webhook is active "
                               "(only one `holo start` may run per bot; call deleteWebhook if you set one)")
        if not r.ok:
            raise RuntimeError(f"getUpdates HTTP {r.status_code}")
        return r.json().get("result", [])

    def drain(self) -> int:
        """Skip everything that arrived while we were offline. Returns number skipped."""
        if not self.ready:
            return 0
        try:
            ups = self._updates(0)
        except Exception as exc:  # noqa: BLE001
            self.last_error = str(exc)[:200]
            return 0
        if ups:
            self._offset = ups[-1]["update_id"] + 1
        return len(ups)

    def poll_messages(self, handler, timeout: int = 0) -> bool:
        """handler(text) -> reply|None, called for text messages of the admin chat. Returns False on network error."""
        if not self.ready:
            return True
        try:
            ups = self._updates(timeout)
            self.last_error = None
        except Exception as exc:  # noqa: BLE001
            self.last_error = str(exc)[:200]
            return False
        for upd in ups:
            self._offset = upd["update_id"] + 1
            msg = upd.get("message") or {}          # edited messages are ignored on purpose
            if str((msg.get("chat") or {}).get("id")) != self.chat_id:
                continue
            text = (msg.get("text") or "").strip()
            if not text:
                continue
            if text.startswith("/"):                # "/cmd@botname args" -> "/cmd args"
                head, _, tail = text.partition(" ")
                text = head.split("@")[0] + (" " + tail if tail else "")
            self.typing()
            try:
                reply = handler(text)
            except Exception as exc:  # noqa: BLE001
                reply = f"internal error: {str(exc)[:200]}"
            if reply:
                self.send(reply)
        return True

    def poll_commands(self, handler):
        """Legacy: slash commands only (used by one-shot `holo once`)."""
        def _h(text):
            if not text.startswith("/"):
                return None
            parts = text.split(maxsplit=1)
            return handler(parts[0].lower(), parts[1] if len(parts) > 1 else "")
        self.poll_messages(_h, 0)
