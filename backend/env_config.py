"""Settings given in the environment, which then win over the page.

Ansible (tryggvang-azure) writes these to /etc/gwless/env from GitHub secrets
and variables, so the accounts gwless uses live in one place and are rotated
the same way as every other app's. A setting that is given here:

  - is used whatever config.yaml says,
  - is shown on the page as set in code, and cannot be changed there,
  - is never written to config.yaml (nor to a backup); the login password
    is kept there only as its hash, the same as one set on the page.

A setting that is not given is set on the page as before, so an install
without these (install.sh) works as it always did.
"""
from __future__ import annotations

import copy
import os

# Environment variable -> (config section, key).
FIELDS: dict[str, tuple[str, str]] = {
    "GWLESS_SOPHOS_HOST": ("sophos", "host"),
    "GWLESS_SOPHOS_USERNAME": ("sophos", "username"),
    "GWLESS_SOPHOS_PASSWORD": ("sophos", "password"),
    "GWLESS_SOPHOS_SNMP_USERNAME": ("sophos", "snmp_username"),
    "GWLESS_SOPHOS_SNMP_AUTH_PASSWORD": ("sophos", "snmp_auth_password"),
    "GWLESS_SOPHOS_SNMP_PRIV_PASSWORD": ("sophos", "snmp_priv_password"),
    "GWLESS_PROXMOX_HOST": ("proxmox", "host"),
    "GWLESS_PROXMOX_TOKEN_ID": ("proxmox", "token_id"),
    "GWLESS_PROXMOX_TOKEN_SECRET": ("proxmox", "token_secret"),
    "GWLESS_UNIFI_HOST": ("unifi", "host"),
    "GWLESS_UNIFI_USERNAME": ("unifi", "username"),
    "GWLESS_UNIFI_PASSWORD": ("unifi", "password"),
}

# Settings that are emptied (and not written) when the one named is given:
# sophos.api_password would otherwise win over GWLESS_SOPHOS_PASSWORD for the
# XML API, and keep an old password alive in config.yaml.
CLEARED_BY: dict[str, tuple[str, str]] = {
    "GWLESS_SOPHOS_PASSWORD": ("sophos", "api_password"),
}

# The dashboard login's password; the username stays as it is (admin).
PASSWORD_ENV = "GWLESS_PASSWORD"


def _env(name: str) -> str:
    return os.environ.get(name, "").strip()


def locked() -> dict[tuple[str, str], str]:
    """(section, key) -> value, for every setting given in the environment."""
    return {path: _env(name) for name, path in FIELDS.items() if _env(name)}


def login_password() -> str:
    """The login password given in the environment, or ""."""
    return _env(PASSWORD_ENV)


def locked_names() -> list[str]:
    """What the page shows as set in code: "sophos.host", …, "app.auth_password"."""
    names = [f"{s}.{k}" for s, k in locked()]
    if login_password():
        names.append("app.auth_password")
    return sorted(names)


def _cleared() -> list[tuple[str, str]]:
    return [path for name, path in CLEARED_BY.items() if _env(name)]


def apply(cfg: dict) -> dict:
    """Put the environment's settings into cfg (in place) and return it."""
    for (section, key), value in locked().items():
        cfg.setdefault(section, {})[key] = value
    for section, key in _cleared():
        cfg.setdefault(section, {})[key] = ""
    return cfg


def for_disk(cfg: dict) -> dict:
    """A copy of cfg without the settings that come from the environment."""
    out = copy.deepcopy(cfg)
    for section, key in [*locked(), *_cleared()]:
        if isinstance(out.get(section), dict):
            out[section].pop(key, None)
    return out
