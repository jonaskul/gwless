"""
The firewall's ARP table over SNMPv3: how hosts with an address set on the
host itself are found.

Such a host never asks for a DHCP lease, but the firewall learns its MAC as
soon as it sends anything through it (it is its gateway). SFOS's SNMP agent
(net-snmp) serves the standard IP-MIB neighbour tables, and an SNMPv3 user
there can only read: SFOS has no SNMP write access at all. So gwless needs no
admin account and no shell on the firewall for this.

Tables read (all standard, none Sophos-specific):
  ipNetToPhysicalTable (IP-MIB, RFC 4293): neighbours with their state
      (reachable, stale, ...), the same as `ip neigh`.
  ipNetToMediaTable (the older IP-MIB table): neighbours without a state,
      used when the agent does not serve the newer table.
  ifDescr (IF-MIB): interface names, for the VLAN (SFOS names VLAN
      interfaces <port>.<vlan id>, e.g. Port2.50).
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)

try:
    from pysnmp.hlapi.v3arch.asyncio import (
        ContextData, ObjectIdentity, ObjectType, SnmpEngine, UdpTransportTarget,
        UsmUserData, bulk_walk_cmd,
        usmAesCfb128Protocol, usmDESPrivProtocol, usmNoPrivProtocol,
        usmHMACMD5AuthProtocol, usmHMAC192SHA256AuthProtocol, usmHMAC384SHA512AuthProtocol,
    )
    PYSNMP_AVAILABLE = True
except ImportError:  # pragma: no cover - pysnmp is in requirements.txt
    PYSNMP_AVAILABLE = False

# The choices SFOS offers for an SNMPv3 user (Administration > SNMP > SNMPv3).
AUTH_PROTOCOLS = ("SHA256", "SHA512", "MD5")
PRIV_PROTOCOLS = ("AES", "DES", "none")

IP_NET_TO_PHYSICAL = (1, 3, 6, 1, 2, 1, 4, 35, 1)
IP_NET_TO_MEDIA = (1, 3, 6, 1, 2, 1, 4, 22, 1)
IF_DESCR = (1, 3, 6, 1, 2, 1, 2, 2, 1, 2)

# ipNetToPhysicalTable columns and values
_PHYS_ADDRESS, _PHYS_TYPE, _PHYS_STATE = 4, 6, 7
_TYPE_INVALID = 2                   # ipNetToPhysicalType / ipNetToMediaType
_STATE_FRESH = {1, 3, 4}            # reachable, delay, probe: answered recently
_STATE_STALE = 2                    # can last for hours on a quiet network
_STATE_GONE = {5, 7}                # invalid, incomplete: no MAC known
# ipNetToMediaTable columns
_MEDIA_PHYS_ADDRESS, _MEDIA_TYPE = 2, 4

_RFC1918 = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

TIMEOUT_SECONDS = 3
RETRIES = 1

Rows = list[tuple[tuple[int, ...], Any]]  # (OID suffix after the table, value)


# ---------------------------------------------------------------------------
# Parsing (no SNMP here: the walk gives rows of (OID suffix, value))
# ---------------------------------------------------------------------------

def _mac(raw: Any) -> str:
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 6:
        return ""
    mac = ":".join(f"{b:02x}" for b in raw)
    return "" if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") else mac


def _private_ipv4(octets: tuple[int, ...]) -> str:
    """Dotted address if octets is a private (RFC 1918) IPv4 address, else ""."""
    if len(octets) != 4 or any(not 0 <= o <= 255 for o in octets):
        return ""
    addr = ipaddress.IPv4Address(bytes(octets))
    return str(addr) if any(addr in net for net in _RFC1918) else ""


def _entry(ip: str, mac: str, if_index: int, if_names: dict[int, str],
           fresh: Optional[bool]) -> dict:
    device = if_names.get(if_index, "")
    vm = re.search(r"\.(\d{1,4})$", device)
    return {
        "ip": ip,
        "mac": mac,
        "device": device,
        "vlan": int(vm.group(1)) if vm else None,
        "fresh": fresh,
    }


def parse_ip_net_to_physical(rows: Rows, if_names: dict[int, str]) -> list[dict]:
    """
    ipNetToPhysicalTable rows -> [{ip, mac, device, vlan, fresh}], for complete
    entries of private IPv4 addresses (the internal networks, not the internet
    provider's side of the WAN port).

    Index: column . ifIndex . addressType (1 = IPv4) . [length 4 .] a.b.c.d
    (net-snmp writes the length; an agent that leaves it out is read too).
    fresh: True for reachable/delay/probe, False for stale, None when the
    agent gives no state.
    """
    cols: dict[tuple[int, ...], dict[int, Any]] = {}
    for suffix, value in rows:
        if len(suffix) < 3:
            continue
        cols.setdefault(suffix[1:], {})[suffix[0]] = value

    entries = []
    for index, row in cols.items():
        if_index, addr_type, addr = index[0], index[1], index[2:]
        if addr_type != 1:
            continue  # IPv6
        if len(addr) == 5 and addr[0] == 4:
            addr = addr[1:]
        ip = _private_ipv4(addr)
        mac = _mac(row.get(_PHYS_ADDRESS))
        if not ip or not mac or row.get(_PHYS_TYPE) == _TYPE_INVALID:
            continue
        state = row.get(_PHYS_STATE)
        if state in _STATE_GONE:
            continue
        fresh = True if state in _STATE_FRESH else False if state == _STATE_STALE else None
        entries.append(_entry(ip, mac, if_index, if_names, fresh))
    return _dedupe(entries)


def parse_ip_net_to_media(rows: Rows, if_names: dict[int, str]) -> list[dict]:
    """
    ipNetToMediaTable rows -> the same entries, with fresh None: this table
    has no state. Index: column . ifIndex . a.b.c.d
    """
    cols: dict[tuple[int, ...], dict[int, Any]] = {}
    for suffix, value in rows:
        if len(suffix) != 6:
            continue
        cols.setdefault(suffix[1:], {})[suffix[0]] = value

    entries = []
    for index, row in cols.items():
        ip = _private_ipv4(index[1:])
        mac = _mac(row.get(_MEDIA_PHYS_ADDRESS))
        if not ip or not mac or row.get(_MEDIA_TYPE) == _TYPE_INVALID:
            continue
        entries.append(_entry(ip, mac, index[0], if_names, None))
    return _dedupe(entries)


def parse_if_names(rows: Rows) -> dict[int, str]:
    out = {}
    for suffix, value in rows:
        if len(suffix) == 1 and isinstance(value, (bytes, bytearray)):
            out[suffix[0]] = value.decode("utf-8", "replace")
    return out


def _dedupe(entries: list[dict]) -> list[dict]:
    """One entry per address (the same address on two interfaces: the first)."""
    seen: set[str] = set()
    out = []
    for e in sorted(entries, key=lambda e: ipaddress.IPv4Address(e["ip"])):
        if e["ip"] not in seen:
            seen.add(e["ip"])
            out.append(e)
    return out


# ---------------------------------------------------------------------------
# SNMP
# ---------------------------------------------------------------------------

def _user(config: dict) -> "UsmUserData":
    username = (config.get("snmp_username") or "").strip()
    auth_key = config.get("snmp_auth_password") or ""
    priv_key = config.get("snmp_priv_password") or ""
    auth = (config.get("snmp_auth_protocol") or "SHA256").upper()
    priv = (config.get("snmp_priv_protocol") or "AES")
    priv = "none" if priv.lower() == "none" else priv.upper()
    if not username:
        raise ValueError("No SNMPv3 username set")
    if auth not in AUTH_PROTOCOLS:
        raise ValueError(f"Unknown SNMPv3 authentication algorithm {auth!r}")
    if priv not in PRIV_PROTOCOLS:
        raise ValueError(f"Unknown SNMPv3 encryption algorithm {priv!r}")
    # Sophos asks for 12 characters; the protocol (RFC 3414) for at least 8.
    if len(auth_key) < 8:
        raise ValueError("The SNMPv3 authentication password must be at least 8 characters")
    if priv != "none" and len(priv_key) < 8:
        raise ValueError("The SNMPv3 encryption password must be at least 8 characters")
    return UsmUserData(
        username,
        authKey=auth_key,
        privKey=priv_key if priv != "none" else None,
        authProtocol={
            "SHA256": usmHMAC192SHA256AuthProtocol,
            "SHA512": usmHMAC384SHA512AuthProtocol,
            "MD5": usmHMACMD5AuthProtocol,
        }[auth],
        privProtocol={
            "AES": usmAesCfb128Protocol,
            "DES": usmDESPrivProtocol,
            "none": usmNoPrivProtocol,
        }[priv],
    )


_HINTS = {
    "timeout": "no answer: is the SNMP agent on, SNMP ticked for this zone under "
               "Administration > Device access, and the encryption password right?",
    "unknownusername": "the firewall has no SNMPv3 user by that name",
    "wrongdigest": "wrong authentication password or algorithm",
    "decryptionerror": "wrong encryption password or algorithm",
    "unsupportedsecuritylevel": "the user's encryption setting differs from the firewall's",
    "authorizationerror": "the user's encryption setting differs from the firewall's, "
                          "or the user may not accept queries",
}


def _explain(error: Any) -> str:
    text = str(error)
    key = re.sub(r"[^a-z]", "", type(error).__name__.lower() + text.lower())
    for word, hint in _HINTS.items():
        if word in key:
            return f"{text} ({hint})"
    return text


async def _walk(engine, user, target, oid: tuple[int, ...]) -> Rows:
    rows: Rows = []
    async for err_ind, err_status, err_index, var_binds in bulk_walk_cmd(
        engine, user, target, ContextData(), 0, 25,
        ObjectType(ObjectIdentity(oid)), lexicographicMode=False,
    ):
        if err_ind:
            raise RuntimeError(f"SNMP: {_explain(err_ind)}")
        if err_status:
            raise RuntimeError(f"SNMP: {_explain(err_status.prettyPrint())}")
        for name, value in var_binds:
            full = tuple(name)
            if full[:len(oid)] != oid:
                continue
            if hasattr(value, "asOctets"):
                value = value.asOctets()
            else:
                try:
                    value = int(value)
                except (TypeError, ValueError):
                    continue  # noSuchObject / endOfMibView
            rows.append((full[len(oid):], value))
    return rows


async def _fetch(config: dict, log: Callable[[str], None]) -> list[dict]:
    if not PYSNMP_AVAILABLE:
        raise RuntimeError("pysnmp is not installed")
    host = (config.get("host") or "").strip()
    if not host:
        raise ValueError("No Sophos host set")
    user = _user(config)
    port = int(config.get("snmp_port") or 161)
    engine = SnmpEngine()
    try:
        target = await UdpTransportTarget.create(
            (host, port), timeout=TIMEOUT_SECONDS, retries=RETRIES)
        if_names = parse_if_names(await _walk(engine, user, target, IF_DESCR))
        log(f"{len(if_names)} interface(s)")
        entries = parse_ip_net_to_physical(
            await _walk(engine, user, target, IP_NET_TO_PHYSICAL), if_names)
        if entries:
            log(f"ipNetToPhysicalTable: {len(entries)} neighbour(s) on private addresses")
            return entries
        entries = parse_ip_net_to_media(
            await _walk(engine, user, target, IP_NET_TO_MEDIA), if_names)
        log(f"ipNetToMediaTable: {len(entries)} neighbour(s) on private addresses (no state)")
        return entries
    finally:
        engine.close_dispatcher()


def fetch_arp_snmp(config: dict) -> list[dict]:
    """
    Read the firewall's ARP table over SNMPv3: [{ip, mac, device, vlan, fresh}].
    Blocking (a few round trips, TIMEOUT_SECONDS each at most): call it from a
    thread, never from a request handler.
    """
    entries = asyncio.run(_fetch(config, logger.debug))
    logger.info("Read %d ARP entries over SNMP", len(entries))
    return entries


def diagnose_snmp(config: dict, log_fn: Callable[..., None]) -> None:
    """The settings page's "Test SNMP": the same read, step by step."""
    host = config.get("host") or "?"
    log_fn(f"SNMPv3 to {host}:{config.get('snmp_port') or 161} as "
           f"{config.get('snmp_username') or '?'} ({config.get('snmp_auth_protocol') or 'SHA256'}"
           f"/{config.get('snmp_priv_protocol') or 'AES'})")
    if (config.get("snmp_auth_protocol") or "SHA256").upper() == "MD5":
        log_fn("MD5 is a weak authentication algorithm: SHA256 or SHA512 is better", "warn")
    priv = (config.get("snmp_priv_protocol") or "AES").lower()
    if priv == "none":
        log_fn("No encryption: the ARP table (addresses and MACs) crosses the network in clear text", "warn")
    elif priv == "des":
        log_fn("DES is a weak encryption algorithm: AES is better", "warn")
    try:
        entries = asyncio.run(_fetch(config, lambda m: log_fn(m, "info")))
    except Exception as e:
        log_fn(str(e), "err", final=True, ok=False)
        return
    log_fn(f"Connected — {len(entries)} host(s) in the ARP table", "ok", final=True, ok=True)
