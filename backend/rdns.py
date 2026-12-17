"""
Reverse DNS names for hosts that only the ARP table knows.

A host with its address set on itself sends no DHCP hostname, so its name is
looked up as a PTR record instead. Lookups run in the background: names()
answers at once from the cache and queues what it does not know, so a slow
or missing DNS server never holds up the client list. A name shows up on the
next refresh after its lookup finishes.
"""
from __future__ import annotations

import logging
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

logger = logging.getLogger(__name__)

TTL_SECONDS = 3600  # names (and "no name") are looked up again after an hour

_lock = threading.Lock()
_cache: dict[str, tuple[str, float]] = {}  # ip -> (short name or "", looked up at)
_pending: set[str] = set()
_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="rdns")


def _short(name: str) -> str:
    """veeamrepo01.lab.example -> veeamrepo01, like DHCP hostnames."""
    return name.split(".", 1)[0] if name else ""


def _lookup(ip: str) -> None:
    try:
        name = _short(socket.gethostbyaddr(ip)[0])
        # Some resolvers answer with the address itself when there is no PTR.
        if name == ip.split(".", 1)[0]:
            name = ""
    except (OSError, UnicodeError):
        name = ""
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
            if (hit is None or now - hit[1] > TTL_SECONDS) and ip not in _pending:
                _pending.add(ip)
                _executor.submit(_lookup, ip)
    return out
