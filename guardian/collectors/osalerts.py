"""OS-native security alerts: Windows Event Log / Defender / Sysmon, macOS XProtect & Gatekeeper."""
from __future__ import annotations

from guardian.models import SecurityEvent
from guardian.platform_utils import os_name


def collect_os_alerts(memory=None) -> list[SecurityEvent]:
    system = os_name()
    if system == "windows":
        from guardian.collectors import winevents
        return winevents.collect_alerts(memory)
    if system == "darwin":
        from guardian.collectors import macoslogs
        return macoslogs.collect_alerts(memory)
    return []  # Linux: process execution comes from auditd, authentication from auth logs/journald
