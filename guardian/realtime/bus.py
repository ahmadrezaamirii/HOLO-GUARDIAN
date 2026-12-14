from collections import deque
from threading import Lock

class EventBus:
    """Small in-process event bus. Subscribers receive normalized SecurityEvent objects."""
    def __init__(self, max_history=1000):
        self._subs=[]; self._history=deque(maxlen=max_history); self._lock=Lock()
    def subscribe(self, callback):
        with self._lock: self._subs.append(callback)
    def publish(self, event):
        with self._lock:
            self._history.append(event)
            subscribers=list(self._subs)
        for cb in subscribers:
            try: cb(event)
            except Exception: pass
    def recent(self, limit=50):
        with self._lock: return list(self._history)[-limit:]
