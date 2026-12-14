"""Unit tests for quarantine / process adapters (safe, no real kills)."""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from guardian.adapters.quarantine import quarantine_file, restore_quarantined
from guardian.adapters.process import terminate_process


def test_quarantine_and_restore():
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "malware_sample.sh"
        src.write_text("#!/bin/sh\necho pwned\n", encoding="utf-8")
        qroot = Path(tmp) / "q"
        result = quarantine_file(str(src), reason="test", quarantine_root=str(qroot))
        assert result["ok"] is True
        assert not src.exists()
        qpath = Path(result["quarantined_path"])
        assert qpath.exists()

        restore = restore_quarantined(str(qpath))
        assert restore["ok"] is True
        assert src.exists()


def test_quarantine_missing_file():
    result = quarantine_file("/nonexistent/path/foo.bin")
    assert result["ok"] is False


def test_terminate_refuses_pid1_and_self():
    import os
    r1 = terminate_process(1)
    assert r1["ok"] is False
    r2 = terminate_process(os.getpid())
    assert r2["ok"] is False
    r3 = terminate_process(-5)
    assert r3["ok"] is False


if __name__ == "__main__":
    test_quarantine_and_restore()
    test_quarantine_missing_file()
    test_terminate_refuses_pid1_and_self()
    print("All adapter tests passed")
