"""
Names of Proxmox VMs and containers, by MAC address.

A guest with its address set on itself has no DHCP hostname, and often no
PTR record either; Proxmox knows its name and its MACs. gwless reads them
with an API token that only needs to read (role PVEAuditor): the guest list
(/cluster/resources) and each guest's config for its net* lines.
"""
from __future__ import annotations

import logging
import re
from typing import Callable, Optional

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logger = logging.getLogger(__name__)

TIMEOUT_SECONDS = 10

# qemu: net0: virtio=BC:24:11:4C:F9:6D,bridge=vmbr0,firewall=1
# lxc:  net0: name=eth0,bridge=vmbr0,hwaddr=BC:24:11:5A:E8:3A,ip=dhcp,type=veth
_MAC_RE = re.compile(r"(?:^|,)(?:[a-z0-9]+|hwaddr)=([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})(?:,|$)")


def _base_url(host: str) -> str:
    host = host.strip().rstrip("/")
    if not host.startswith("http"):
        host = f"https://{host}"
    if not re.search(r":\d+$", host.split("//", 1)[1]):
        host += ":8006"
    return host


def macs_in_config(config: dict) -> list[str]:
    """The MACs of a guest's net0, net1, … lines, lower case."""
    macs = []
    for key, value in config.items():
        if re.fullmatch(r"net\d+", key) and isinstance(value, str):
            m = _MAC_RE.search(value)
            if m:
                macs.append(m.group(1).lower())
    return macs


def fetch_guest_names(config: dict, log: Optional[Callable[[str], None]] = None) -> dict[str, dict]:
    """
    {mac: {name, vmid, node, type}} for every VM and container the token can
    see. config: host (address or URL, port 8006 by default), token_id
    (user@realm!tokenname), token_secret, verify_ssl.
    """
    host = (config.get("host") or "").strip()
    token_id = (config.get("token_id") or "").strip()
    secret = (config.get("token_secret") or "").strip()
    if not host:
        raise ValueError("No Proxmox host set")
    if not token_id or "!" not in token_id or not secret:
        raise ValueError("Set the API token as user@realm!name and its secret")
    base = _base_url(host) + "/api2/json"
    session = requests.Session()
    session.headers["Authorization"] = f"PVEAPIToken={token_id}={secret}"
    session.verify = bool(config.get("verify_ssl", False))

    def get(path: str):
        resp = session.get(base + path, timeout=TIMEOUT_SECONDS)
        if resp.status_code == 401:
            raise RuntimeError("Proxmox refused the API token (401): check its ID and secret")
        if resp.status_code == 403:
            raise RuntimeError("The API token may not read this (403): give it the role "
                               "PVEAuditor on /")
        resp.raise_for_status()
        return resp.json().get("data")

    guests = [g for g in (get("/cluster/resources?type=vm") or [])
              if g.get("type") in ("qemu", "lxc") and not g.get("template")]
    if log:
        log(f"{len(guests)} VM(s) and container(s)")
    names: dict[str, dict] = {}
    for g in guests:
        node, vmid, kind = g.get("node"), g.get("vmid"), g.get("type")
        try:
            cfg = get(f"/nodes/{node}/{kind}/{vmid}/config") or {}
        except requests.RequestException as e:
            logger.warning("Proxmox: no config for %s %s: %s", kind, vmid, e)
            continue
        name = g.get("name") or cfg.get("name") or cfg.get("hostname") or str(vmid)
        for mac in macs_in_config(cfg):
            names[mac] = {"name": name, "vmid": vmid, "node": node, "type": kind}
    logger.info("Proxmox: %d guest(s), %d MAC(s)", len(guests), len(names))
    return names


def diagnose(config: dict, log_fn: Callable[..., None]) -> None:
    """The settings page's "Test Proxmox"."""
    log_fn(f"Proxmox API at {_base_url(config.get('host') or '?')} as {config.get('token_id') or '?'}")
    try:
        names = fetch_guest_names(config, lambda m: log_fn(m, "info"))
    except Exception as e:
        log_fn(str(e), "err", final=True, ok=False)
        return
    log_fn(f"Connected — {len(names)} MAC address(es) with a guest name", "ok", final=True, ok=True)
