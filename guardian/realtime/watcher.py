"""Optional watchdog-backed real-time FIM. Falls back to a no-op when watchdog is absent.

The watcher only *records* touched paths (cheap, thread-safe). The agent calls ``drain()`` once
per cycle; paths that stayed quiet for ``settle`` seconds are hashed and returned as
``file_observed`` events, so editors/downloads that write a file in many chunks produce ONE
event and the normal scan pipeline (YARA/ClamAV/correlation) is reused.
"""
import threading
import time
from pathlib import Path

from guardian.collectors.files import sha256_file
from guardian.models import SecurityEvent


class FileEventWatcher:
    def __init__(self, paths, extensions=None, bus=None, settle=1.0, skip_dirs=()):
        self.paths = [str(x) for x in paths]
        self.extensions = {(x if str(x).startswith(".") else f".{x}").lower() for x in (extensions or [])}
        self.bus = bus
        self.observer = None
        self.settle = settle
        self.skip = [str(Path(s).resolve()) for s in skip_dirs if s]
        self._pending: dict = {}
        self._lock = threading.Lock()

    def _allowed(self, path):
        candidate = Path(path)
        if self.extensions and candidate.suffix.lower() not in self.extensions:
            return False
        try:
            resolved = candidate.resolve(strict=False)
        except OSError:
            return False
        # Use path ancestry, not string-prefix matching: /safe-evil must not
        # accidentally be treated as a child of /safe.
        return not any(resolved == Path(s) or Path(s) in resolved.parents for s in self.skip)

    def touch(self, path):
        if self._allowed(path):
            with self._lock:
                self._pending[str(path)] = time.monotonic()

    def start(self):
        try:
            from watchdog.events import FileSystemEventHandler
            from watchdog.observers import Observer
        except ImportError:
            return False
        outer = self

        class Handler(FileSystemEventHandler):
            def on_created(self, e):
                if not e.is_directory:
                    outer.touch(e.src_path)

            def on_modified(self, e):
                if not e.is_directory:
                    outer.touch(e.src_path)

            def on_moved(self, e):
                if not e.is_directory:
                    outer.touch(e.dest_path)

        self.observer = Observer()
        for raw in self.paths:
            p = Path(raw)
            if p.exists():
                self.observer.schedule(Handler(), str(p), recursive=p.is_dir())
        self.observer.start()
        return True

    def drain(self):
        now = time.monotonic()
        with self._lock:
            ready = [p for p, t in self._pending.items() if now - t >= self.settle]
            for p in ready:
                self._pending.pop(p, None)
        events = []
        for raw in ready:
            try:
                p = Path(raw)
                if p.is_symlink() or not p.is_file():
                    continue
                st = p.stat()
                digest = sha256_file(p)
                if digest is None:
                    continue
                after = p.stat()
                if (after.st_size, after.st_mtime_ns) != (st.st_size, st.st_mtime_ns):
                    # A write raced the hash; watchdog will normally deliver another
                    # modify event, so do not publish a mismatched hash/metadata pair.
                    self.touch(raw)
                    continue
                data = {"path": str(p.resolve()), "size": st.st_size, "mtime": st.st_mtime, "mtime_ns": st.st_mtime_ns,
                        "sha256": digest, "realtime": True}
                ev = SecurityEvent("filesystem_realtime", "file_observed", data=data,
                                   summary=f"File changed/new (realtime): {p.name}")
                events.append(ev)
                if self.bus:
                    self.bus.publish(ev)
            except OSError:
                continue
        return events

    def stop(self):
        if self.observer:
            self.observer.stop()
            self.observer.join(timeout=3)
            self.observer = None
