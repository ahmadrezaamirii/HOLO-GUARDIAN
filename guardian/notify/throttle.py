"""Notification throttling: per-key cooldown + global per-minute cap (anti alert-storm)."""
import time
from collections import deque


class NotificationThrottle:
    def __init__(self, cooldown_seconds=300, max_per_minute=6, clock=time.monotonic):
        self.cooldown = float(cooldown_seconds)
        self.max_per_minute = int(max_per_minute)
        self._clock = clock
        self._last: dict = {}
        self._sent: deque = deque()
        self.suppressed = 0

    def allow(self, key: str) -> bool:
        now = self._clock()
        while self._sent and now - self._sent[0] > 60:
            self._sent.popleft()
        last = self._last.get(key)
        if (last is not None and now - last < self.cooldown) or \
                (self.max_per_minute > 0 and len(self._sent) >= self.max_per_minute):
            self.suppressed += 1
            return False
        self._last[key] = now
        self._sent.append(now)
        if len(self._last) > 5000:  # bounded memory
            for k in [k for k, t in self._last.items() if now - t > self.cooldown]:
                self._last.pop(k, None)
        return True
