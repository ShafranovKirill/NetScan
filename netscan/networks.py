"""Load a local subnet list and keep the preferred subnet first in a scan."""
from pathlib import Path

from PySide6.QtCore import QStandardPaths

from netscan.core import normalize_networks

DEFAULT_PRIMARY = '10.133.51.0/24'


def local_networks():
    data = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.GenericDataLocation)
    path = Path(data) / 'NetScan' / 'subnets.txt'
    try:
        if path.stat().st_size <= 256_000:
            return normalize_networks(path.read_text(encoding='utf-8-sig'))
    except (OSError, ValueError):
        pass
    return []


def prioritize(networks, primary):
    return list(dict.fromkeys([primary, *networks]))
