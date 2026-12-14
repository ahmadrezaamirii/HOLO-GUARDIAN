"""
Cross-platform desktop notifications.
Tries: plyer → notify-send (Linux) → osascript (macOS) → PowerShell (Windows).
Never raises; returns success bool.
"""

from guardian.platform_utils import os_name, run_cmd, which


def send_desktop_notification(title: str, message: str, urgency: str = "normal") -> bool:
    title = (title or "HOLO Guardian")[:120]
    message = (message or "")[:500]

    # 1) plyer if installed
    try:
        from plyer import notification
        notification.notify(title=title, message=message, app_name="HOLO Guardian", timeout=10)
        return True
    except Exception:
        pass

    system = os_name()
    if system == "linux":
        return _linux(title, message, urgency)
    if system == "darwin":
        return _darwin(title, message)
    if system == "windows":
        return _windows(title, message)
    return False


def _linux(title: str, message: str, urgency: str) -> bool:
    if which("notify-send"):
        urg = urgency if urgency in ("low", "normal", "critical") else "normal"
        code, _, _ = run_cmd(["notify-send", "-u", urg, "-a", "HOLO Guardian", title, message])
        return code == 0
    return False


def _darwin(title: str, message: str) -> bool:
    # Escape for AppleScript
    def esc(s: str) -> str:
        return s.replace("\\", "\\\\").replace('"', '\\"')

    script = f'display notification "{esc(message)}" with title "{esc(title)}"'
    code, _, _ = run_cmd(["osascript", "-e", script])
    return code == 0


def _windows(title: str, message: str) -> bool:
    # PowerShell balloon via System.Windows.Forms
    def esc(s: str) -> str:
        return s.replace("'", "''")

    ps = (
        "Add-Type -AssemblyName System.Windows.Forms; "
        "$n = New-Object System.Windows.Forms.NotifyIcon; "
        "$n.Icon = [System.Drawing.SystemIcons]::Information; "
        "$n.Visible = $true; "
        f"$n.ShowBalloonTip(8000, '{esc(title)}', '{esc(message)}', "
        "[System.Windows.Forms.ToolTipIcon]::Warning); "
        "Start-Sleep -Seconds 9; $n.Dispose()"
    )
    code, _, _ = run_cmd(["powershell", "-NoProfile", "-Command", ps], timeout=20)
    return code == 0
