from .clamav import scan_with_clamav
from .yara import scan_with_yara

__all__ = ["scan_with_clamav", "scan_with_yara"]
