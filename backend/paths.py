"""Where gwless keeps its files, and who updates it.

GWLESS_DATA_DIR: the folder for config.yaml, history.db, oui.json and
initial-admin-password. The Ansible role sets it (/var/lib/gwless, its own
volume), so the code under /opt can be replaced without touching the data.
Unset, they stay where install.sh puts them: in /opt/gwless, next to the code
(and in the current directory for development and tests).

GWLESS_MANAGED: set (to who manages it, e.g. "ansible") when gwless is
installed and updated from outside. The in-app update and OS update are then
off, and a restart is done by exiting, for systemd to start it again.
"""
from __future__ import annotations

import os
from pathlib import Path

INSTALL_DIR = Path("/opt/gwless")

_data = os.environ.get("GWLESS_DATA_DIR", "").strip()
DATA_DIR: Path | None = Path(_data) if _data else None

MANAGED: str = os.environ.get("GWLESS_MANAGED", "").strip()


def data_file(name: str) -> Path:
    """name in GWLESS_DATA_DIR, or in /opt/gwless when that is not set."""
    return (DATA_DIR or INSTALL_DIR) / name
