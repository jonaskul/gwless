"""
Reverse DNS names for hosts that only the ARP table knows.

A host with its address set on itself sends no DHCP hostname, so its name is
looked up as a PTR record instead, and failing that by asking the host
itself for its NetBIOS name (what Windows answers to `nbtstat -A`; UDP 137,
one packet each way). Lookups run in the background: names()
answers at once from the cache and queues what it does not know, so a slow
or missing DNS server never holds up the client list. A name shows up on the
next refresh after its lookup finishes.
"""
from __future__ import annotations

import logging
import os
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor

logger = logging.getLogger(__name__)

TTL_SECONDS = 3600          # a name is looked up again after an hour
MISS_TTL_SECONDS = 600      # "no name" after 10 minutes, so a new PTR shows up soon
NETBIOS_PORT = 137
NETBIOS_TIMEOUT = 1.0

_lock = threading.Lock()
_cache: dict[str, tuple[str, float]] = {}  # ip -> (short name or "", looked up at)
_pending: set[str] = set()
_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="rdns")


def _short(name: str) -> str:
    """veeamrepo01.lab.example -> veeamrepo01, like DHCP hostnames."""
    return name.split(".", 1)[0] if name else ""


# NetBIOS node status request for "*" (RFC 1002 4.2.17): header, the
# encoded name "*" padded with zero bytes, type NBSTAT, class IN.
_NBSTAT_NAME = b"\x20" + b"CK" + b"AA" * 15 + b"\x00"
_NBSTAT_QUESTION = _NBSTAT_NAME + b"\x00\x21\x00\x01"


def parse_node_status(data: bytes, tid: bytes) -> str:
    """The host's own name (a unique name with suffix 0x00) from a node
    status response, or ""."""
    if len(data) < 57 or data[:2] != tid:
        return ""
    # The answer repeats the question's name (34 bytes) after the header.
    off = 12 + len(_NBSTAT_NAME) + 2 + 2 + 4  # type, class, TTL
    rdlength = struct.unpack(">H", data[off:off + 2])[0]
    count = data[off + 2]
    entries = data[off + 3:off + 2 + rdlength]
    for i in range(count):
        entry = entries[i * 18:(i + 1) * 18]
        if len(entry) < 18:
            break
        name, suffix, flags = entry[:15], entry[15], struct.unpack(">H", entry[16:18])[0]
        if suffix == 0x00 and not flags & 0x8000:  # workstation name, not a group
            text = name.decode("ascii", "replace").strip(" \x00")
            if text and text.isprintable():
                return text.lower()
    return ""


def netbios_name(ip: str, port: int = NETBIOS_PORT, timeout: float = NETBIOS_TIMEOUT) -> str:
    """Ask the host for its NetBIOS name; "" when it does not answer."""
    tid = os.urandom(2)
    request = tid + b"\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" + _NBSTAT_QUESTION
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            # Connected: the kernel drops replies from any other address.
            sock.connect((ip, port))
            sock.send(request)
            data = sock.recv(1024)
    except OSError:
        return ""
    return parse_node_status(data, tid)


def _lookup(ip: str) -> None:
    try:
        name = _short(socket.gethostbyaddr(ip)[0])
        # Some resolvers answer with the address itself when there is no PTR.
        if name == ip.split(".", 1)[0]:
            name = ""
    except (OSError, UnicodeError):
        name = ""
    if not name:
        name = netbios_name(ip)
    with _lock:
        _cache[ip] = (name, time.time())
        _pending.discard(ip)


def names(ips: list[str]) -> dict[str, str]:
    """Return the cached name of each address; look up the rest in the background."""
    now = time.time()
    out: dict[str, str] = {}
    with _lock:
        for ip in ips:
            hit = _cache.get(ip)
            if hit:
                out[ip] = hit[0]
            ttl = TTL_SECONDS if hit and hit[0] else MISS_TTL_SECONDS
            if (hit is None or now - hit[1] > ttl) and ip not in _pending:
                _pending.add(ip)
                _executor.submit(_lookup, ip)
    return out
