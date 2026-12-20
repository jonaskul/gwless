"""
Gwless — FastAPI application entry point.
API routes MUST be defined before StaticFiles mount.
"""
from __future__ import annotations

import asyncio
import copy
import hmac
import io
import ipaddress
import json
import logging
import os
import secrets
import signal
import subprocess
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any, Literal, Optional

import yaml
from fastapi import Body, Depends, FastAPI, File, Header, HTTPException, Query, Request, UploadFile
from fastapi.responses import JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from . import auth
from . import env_config, paths
from .cache import TTLCache
from . import history
from . import rdns
from .history import init_db, record_seen, get_device, get_recent_events, set_custom_name, get_all_custom_names
from .merger import merge_clients, normalize_mac
from .oui import lookup as oui_lookup, ensure_oui_db, download_oui_db
from .syslog_server import SyslogReceiver

logger = logging.getLogger(__name__)

_test_executor = ThreadPoolExecutor(max_workers=3)
_history_last_ts: float = 0.0

# ---------------------------------------------------------------------------
# Config path resolution
# ---------------------------------------------------------------------------

def _config_path() -> Path:
    """Return the writable config.yaml path."""
    if paths.DATA_DIR:
        return paths.data_file("config.yaml")
    preferred = paths.data_file("config.yaml")
    if preferred.exists():
        return preferred
    local = Path("config.yaml")
    if local.exists():
        return local
    # Fallback: write next to the example
    example = Path("config.yaml.example")
    if example.exists():
        return Path("config.yaml")
    return preferred


def _load_config() -> dict:
    candidates = (
        [paths.data_file("config.yaml")]
        if paths.DATA_DIR
        else [paths.data_file("config.yaml"), Path("config.yaml")]
    )
    for path in candidates:
        if path.exists():
            with open(path) as f:
                cfg = yaml.safe_load(f) or {}
            logger.info("Loaded config from %s", path)
            return cfg
    logger.warning("No config.yaml found at %s — starting with empty config",
                   " or ".join(str(p) for p in candidates))
    return {}


def _save_config(cfg: dict) -> None:
    path = _config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    # Write to temp file first, then rename atomically — prevents empty config
    # on startup if the service crashes during a write.
    tmp = path.with_suffix(".yaml.tmp")
    with open(tmp, "w") as f:
        # Settings from the environment (Ansible) are never written here.
        yaml.dump(env_config.for_disk(cfg), f, default_flow_style=False, allow_unicode=True)
    tmp.chmod(0o600)
    tmp.replace(path)  # atomic on Linux
    logger.info("Config saved to %s", path)


# ---------------------------------------------------------------------------
# Runtime config — mutable, reloaded after saves
# ---------------------------------------------------------------------------

CONFIG: dict = env_config.apply(_load_config())

# Defaults for missing keys
CONFIG.setdefault("sophos", {
    "host": "", "api_port": 4444,
    "username": "admin", "password": "", "api_password": "",
    "verify_ssl": False, "poll_interval_config": 300,
})
CONFIG.setdefault("unifi", {
    "host": "", "port": 443, "username": "", "password": "",
    "site": "default", "verify_ssl": False, "poll_interval": 30,
})
CONFIG.setdefault("proxmox", {"host": "", "token_id": "", "token_secret": "", "verify_ssl": False})
CONFIG.setdefault("app", {"port": 8080, "log_level": "info", "oui_update_on_start": True, "secret": ""})
CONFIG.setdefault("syslog", {"enabled": False, "port": 514, "bind_host": "0.0.0.0"})


def _ensure_login() -> None:
    """The dashboard always requires a login: make sure one exists.

    A new install (or an upgrade from a version where login was off) gets a
    random password, written to initial-admin-password next to config.yaml.
    """
    changed, created = auth.ensure_credentials(CONFIG)
    # GWLESS_PASSWORD (Ansible) is the password: a different one in
    # config.yaml is replaced, which also ends every session made with it.
    env_password = env_config.login_password()
    if env_password and len(env_password) < auth.MIN_PASSWORD_LENGTH:
        raise SystemExit(f"{env_config.PASSWORD_ENV} must be at least "
                         f"{auth.MIN_PASSWORD_LENGTH} characters")
    if env_password and not auth.verify_password(env_password, CONFIG["app"].get("auth_password_hash", "")):
        auth.set_password(CONFIG, env_password)
        changed, created = True, ""
    path = _config_path()
    if not path.exists():
        return  # no config on disk (tests, dev runs): keep it in memory only
    if env_password:
        auth.remove_initial_password(path.parent)
    if changed:
        _save_config(CONFIG)
    if created:
        f = auth.write_initial_password(path.parent, CONFIG["app"]["auth_username"], created)
        logger.warning("Created the dashboard login %r; its password is in %s",
                       CONFIG["app"]["auth_username"], f)


_ensure_login()

# ---------------------------------------------------------------------------
# Caches
# ---------------------------------------------------------------------------

# The firewall's ARP table is read over SNMPv3 this often, in a thread of its
# own.
ARP_POLL_SECONDS = 120
# After this many failed reads in a row the last table is no longer served.
ARP_MAX_FAILURES = 3

# Leases come from the syslog receiver; this keeps its last answer.
LEASES_TTL_SECONDS = 60


def _unifi_interval() -> int:
    return max(5, int(CONFIG["unifi"].get("poll_interval", 30) or 30))


def _sophos_cfg_interval() -> int:
    return max(30, int(CONFIG["sophos"].get("poll_interval_config", 300) or 300))


# Guest names change seldom: read them every 10 minutes.
PROXMOX_POLL_SECONDS = 600


def _stale_after(interval: int) -> int:
    """UniFi and the Sophos XML API are read by the poll thread, every
    interval; their data counts as stale once a read is overdue (it failed,
    or the source is slow), not as soon as an interval has passed."""
    return 2 * interval + 15


_cache_leases    = TTLCache(ttl=LEASES_TTL_SECONDS)
_cache_sophos_cfg = TTLCache(ttl=_stale_after(_sophos_cfg_interval()))
_cache_unifi     = TTLCache(ttl=_stale_after(_unifi_interval()))
_cache_arp       = TTLCache(ttl=ARP_POLL_SECONDS)
_cache_proxmox   = TTLCache(ttl=_stale_after(PROXMOX_POLL_SECONDS))

_proxmox_error: Optional[str] = None
_proxmox_wakeup = threading.Event()  # set: read the Proxmox guests now
_proxmox_thread: Optional[threading.Thread] = None
_sophos_error: Optional[str] = None
_arp_error:    Optional[str] = None
_arp_failures: int = 0      # failed ARP reads in a row
_arp_wakeup = threading.Event()  # set to read the ARP table now (settings saved, refresh)
_arp_thread: Optional[threading.Thread] = None
_unifi_error:  Optional[str] = None

# The poll thread reads UniFi and the Sophos XML API, so a page never waits
# for them (nor blocks every other request while it does).
_poll_wakeup = threading.Event()      # set: read both sources now
_poll_thread: Optional[threading.Thread] = None
_poll_cond = threading.Condition()
_poll_cycles = 0                       # finished poll rounds
_poll_started = 0                      # started poll rounds
_polled_since_reset = False            # a round finished since start / settings saved
_config_gen = 0                        # +1 on every settings save (see _rebuild_caches)

_syslog_receiver: Optional[SyslogReceiver] = None

# Reuse the UniFi client across cache refreshes so the TCP+SSL session and
# login cookie survive between calls (saves one round-trip per cache miss).
_unifi_client: Optional[Any] = None


def _rebuild_caches() -> None:
    """Recreate caches with updated TTLs after config change."""
    global _cache_leases, _cache_sophos_cfg, _cache_unifi, _cache_arp, _unifi_client
    global _polled_since_reset, _config_gen, _sophos_error, _unifi_error
    global _cache_proxmox, _proxmox_error
    with _poll_cond:
        _sophos_error = _unifi_error = _proxmox_error = None
        _cache_proxmox = TTLCache(ttl=_stale_after(PROXMOX_POLL_SECONDS))
        # A poll round still running with the old settings sees the new
        # generation and throws its result (and its UniFi login) away.
        _config_gen += 1
        _cache_leases    = TTLCache(ttl=LEASES_TTL_SECONDS)
        _cache_sophos_cfg = TTLCache(ttl=_stale_after(_sophos_cfg_interval()))
        _cache_unifi     = TTLCache(ttl=_stale_after(_unifi_interval()))
        _cache_arp       = TTLCache(ttl=ARP_POLL_SECONDS)
        _unifi_client    = None  # force re-auth on next fetch
        _polled_since_reset = False
        _poll_wakeup.set()  # under the lock: the loop takes wakeup and generation together
        _proxmox_wakeup.set()


def _start_syslog_if_enabled() -> None:
    """Start (or restart) the syslog receiver according to current CONFIG."""
    global _syslog_receiver
    if _syslog_receiver is not None:
        _syslog_receiver.stop()
        _syslog_receiver = None
    cfg = CONFIG.get("syslog", {})
    if cfg.get("enabled", False):
        _syslog_receiver = SyslogReceiver(
            bind_host=cfg.get("bind_host", "0.0.0.0"),
            port=int(cfg.get("port", 514)),
        )
        _syslog_receiver.start()


_start_syslog_if_enabled()


# ---------------------------------------------------------------------------
# Data fetchers
# ---------------------------------------------------------------------------

def _get_sophos_leases() -> list[dict]:
    """
    Active leases, from the syslog receiver (the firewall's DHCP events).
    Until it has heard any, the last leases it gave are shown as stale.
    """
    global _sophos_error

    if _syslog_receiver is not None and CONFIG.get("syslog", {}).get("enabled", False):
        leases = _syslog_receiver.get_leases()
        if leases:
            _cache_leases.set(leases)
            _sophos_error = None
            return leases

    entry = _cache_leases.get()  # stale once older than LEASES_TTL_SECONDS
    return entry.data if entry else []


def _snmp_enabled() -> bool:
    return bool(CONFIG["sophos"].get("snmp_enabled", False))


def poll_arp_once() -> None:
    """
    Read the firewall's ARP table over SNMPv3 into _cache_arp. Runs in the
    ARP thread, never in a request: with the firewall not answering, a read
    waits for its timeouts.
    """
    global _arp_error, _arp_failures
    if not _snmp_enabled():
        _cache_arp.invalidate()
        _arp_error = None
        _arp_failures = 0
        return
    try:
        from . import snmp_arp
        entries = snmp_arp.fetch_arp_snmp(dict(CONFIG["sophos"]))
    except Exception as e:
        _arp_error = str(e)
        _arp_failures += 1
        logger.error("Sophos SNMP (ARP table) error: %s", e)
        # Old entries are served a few polls at most, not for ever.
        if _arp_failures >= ARP_MAX_FAILURES:
            _cache_arp.invalidate()
        return
    _cache_arp.set(entries)
    _arp_error = None
    _arp_failures = 0


def _arp_loop() -> None:
    while True:
        try:
            poll_arp_once()
        except Exception:  # never let the thread die
            logger.exception("ARP poll failed")
        _arp_wakeup.wait(ARP_POLL_SECONDS)
        _arp_wakeup.clear()


def _start_arp_thread() -> None:
    global _arp_thread
    if _arp_thread is not None and _arp_thread.is_alive():
        return
    _arp_thread = threading.Thread(target=_arp_loop, name="arp-poll", daemon=True)
    _arp_thread.start()


def _get_sophos_arp() -> list[dict]:
    """
    The firewall's ARP table as last read by the ARP thread, with names: how
    hosts with an address set on themselves are found. A Proxmox guest is
    named by Proxmox; the rest by PTR or NetBIOS (rdns). Needs SNMP (off:
    nothing).
    """
    if not _snmp_enabled():
        return []
    entry = _cache_arp.get()
    entries = entry.data if entry else []
    guests = _get_proxmox_names()
    names = rdns.names([e["ip"] for e in entries if normalize_mac(e["mac"]) not in guests])
    return [{**e, "hostname": (guests.get(normalize_mac(e["mac"])) or {}).get("name")
             or names.get(e["ip"], "")} for e in entries]


def refresh_sophos_config() -> None:
    """Read the DHCP servers and reservations (XML API). Poll thread only."""
    global _sophos_error
    with _poll_cond:
        gen, sophos_cfg = _config_gen, dict(CONFIG["sophos"])
    if not (sophos_cfg.get("host") or "").strip():
        with _poll_cond:
            if gen == _config_gen:
                _cache_sophos_cfg.invalidate()
        return
    try:
        from .sophos import fetch_dhcp_server_config
        data, error = fetch_dhcp_server_config(sophos_cfg), None
    except Exception as e:
        data, error = None, str(e)
        logger.error("Sophos XML API error: %s", e)
    with _poll_cond:
        if gen != _config_gen:
            return  # settings saved meanwhile: read with the new ones next round
        _sophos_error = error
        if error is None:
            _cache_sophos_cfg.set(data)
        else:
            entry = _cache_sophos_cfg.get()
            if entry:
                entry.stale = True


def refresh_unifi() -> None:
    """Read the UniFi client list and APs. Poll thread only."""
    global _unifi_error, _unifi_client
    with _poll_cond:
        gen, unifi_cfg, client = _config_gen, dict(CONFIG.get("unifi", {})), _unifi_client
    host = (unifi_cfg.get("host") or "").strip()
    if not host:
        with _poll_cond:
            if gen == _config_gen:
                _cache_unifi.invalidate()
        return
    data, error = None, None
    try:
        from .unifi import UniFiClient
        if not host.startswith("http"):
            host = f"https://{host}:{unifi_cfg.get('port', 443)}"
        unifi_cfg = {**unifi_cfg, "host": host}
        # Reuse the logged-in client; make one on first call or after a save.
        if client is None:
            client = UniFiClient(unifi_cfg)
        try:
            data = {"clients": client.fetch_clients(), "ap_map": client.fetch_ap_map()}
        except Exception:
            # Session may have expired — try once more with a fresh client.
            client = UniFiClient(unifi_cfg)
            data = {"clients": client.fetch_clients(), "ap_map": client.fetch_ap_map()}
    except Exception as e:
        error, client = str(e), None  # log in afresh next time
        logger.error("UniFi error: %s", e)
    with _poll_cond:
        if gen != _config_gen:
            return  # settings saved meanwhile: this client and data are the old ones
        _unifi_client, _unifi_error = client, error
        if error is None:
            _cache_unifi.set(data)
        else:
            entry = _cache_unifi.get()
            if entry:
                entry.stale = True


def refresh_proxmox() -> None:
    """Read the Proxmox guests' names by MAC. Poll thread only."""
    global _proxmox_error
    with _poll_cond:
        gen, px_cfg = _config_gen, dict(CONFIG.get("proxmox", {}))
    if not (px_cfg.get("host") or "").strip():
        with _poll_cond:
            if gen == _config_gen:
                _cache_proxmox.invalidate()
                _proxmox_error = None
        return
    try:
        from .proxmox import fetch_guest_names
        data, error = fetch_guest_names(px_cfg), None
    except Exception as e:
        data, error = None, str(e)
        logger.error("Proxmox API error: %s", e)
    with _poll_cond:
        if gen != _config_gen:
            return
        _proxmox_error = error
        if error is None:
            _cache_proxmox.set(data)
        else:
            entry = _cache_proxmox.get()
            if entry:
                entry.stale = True


def _get_proxmox_names() -> dict:
    """{mac: {name, vmid, node, type}} as last read by the poll thread."""
    entry = _cache_proxmox.get()
    return entry.data if entry else {}


def _poll_loop(stop: Optional[threading.Event] = None) -> None:
    """Read UniFi and the XML API, each on its interval, or both at once when
    woken (refresh, settings saved, reservation changed). stop: for tests."""
    global _poll_cycles, _poll_started, _polled_since_reset
    next_unifi = next_sophos = 0.0
    while stop is None or not stop.is_set():
        # Wakeup and generation are taken together: a save sets both under
        # the lock, so it either wakes this round (which then reads both
        # sources with the new settings) or the next one.
        with _poll_cond:
            forced = _poll_wakeup.is_set()
            _poll_wakeup.clear()
            round_gen = _config_gen
            _poll_started += 1
        now = time.monotonic()
        if forced or now >= next_unifi:
            try:
                refresh_unifi()
            except Exception:  # never let the thread die
                logger.exception("UniFi poll failed")
            next_unifi = time.monotonic() + _unifi_interval()
        if forced or now >= next_sophos:
            try:
                refresh_sophos_config()
            except Exception:
                logger.exception("Sophos XML API poll failed")
            next_sophos = time.monotonic() + _sophos_cfg_interval()
        with _poll_cond:
            _poll_cycles += 1
            # Only a round run wholly with the current settings counts.
            if round_gen == _config_gen:
                _polled_since_reset = True
            _poll_cond.notify_all()
        _poll_wakeup.wait(max(0.0, min(next_unifi, next_sophos) - time.monotonic()))


def _proxmox_loop(stop: Optional[threading.Event] = None) -> None:
    """Read the Proxmox guest names every PROXMOX_POLL_SECONDS, or now when
    woken. Its own thread: a Proxmox host that is down (10 s timeout) never
    holds up the UniFi and XML API round that pages wait for."""
    while stop is None or not stop.is_set():
        # Cleared before the read: a save during it wakes the next one at once.
        _proxmox_wakeup.clear()
        try:
            refresh_proxmox()
        except Exception:  # never let the thread die
            logger.exception("Proxmox poll failed")
        _proxmox_wakeup.wait(PROXMOX_POLL_SECONDS)


def _start_proxmox_thread() -> None:
    global _proxmox_thread
    if _proxmox_thread is not None and _proxmox_thread.is_alive():
        return
    _proxmox_thread = threading.Thread(target=_proxmox_loop, name="proxmox-poll", daemon=True)
    _proxmox_thread.start()


def _start_poll_thread() -> None:
    global _poll_thread
    if _poll_thread is not None and _poll_thread.is_alive():
        return
    _poll_thread = threading.Thread(target=_poll_loop, name="source-poll", daemon=True)
    _poll_thread.start()


def _wait_for_poll_round(timeout: float) -> None:
    """Block until the poll thread finishes a round that started after now
    (not one already running, which may have read a source before the call)."""
    with _poll_cond:
        started = _poll_started
        _poll_wakeup.set()
        _poll_cond.wait_for(lambda: _poll_cycles > started, timeout)


async def _await_first_poll(timeout: float = 20) -> None:
    """
    Right after start or a settings save the caches are empty: wait (without
    holding up other requests) for the poll thread's first round, rather than
    show an empty table until the next refresh. Otherwise return at once.
    """
    with _poll_cond:
        if _polled_since_reset:
            return
    if _poll_thread is None or not _poll_thread.is_alive():
        return

    def wait() -> None:
        with _poll_cond:
            _poll_cond.wait_for(lambda: _polled_since_reset, timeout)

    await asyncio.to_thread(wait)


def _get_sophos_config() -> dict:
    """The DHCP servers and reservations as last read by the poll thread."""
    entry = _cache_sophos_cfg.get()
    return entry.data if entry else {"servers": [], "static_entries": []}


def _get_unifi_data() -> dict:
    """The UniFi clients and APs as last read by the poll thread."""
    entry = _cache_unifi.get()
    return entry.data if entry else {"clients": [], "ap_map": {}}


def _get_merged_clients() -> list[dict]:
    leases = _get_sophos_leases()
    sophos_cfg = _get_sophos_config()
    unifi_data = _get_unifi_data()

    merged = merge_clients(
        sophos_leases=leases,
        sophos_static=sophos_cfg.get("static_entries", []),
        unifi_clients=unifi_data.get("clients", []),
        unifi_aps=unifi_data.get("ap_map", {}),
        sophos_servers=sophos_cfg.get("servers", []),
        sophos_arp=_get_sophos_arp(),
    )

    custom_names = get_all_custom_names()
    proxmox_names = _get_proxmox_names()
    for c in merged:
        mac = c.get("mac", "")
        # A Proxmox guest: its name there when nothing else named it.
        guest = proxmox_names.get(mac)
        c["proxmox"] = guest
        if guest and not c.get("hostname"):
            c["hostname"] = guest["name"]
        if c.get("unifi") and c["unifi"].get("oui"):
            c["vendor"] = c["unifi"]["oui"]
        else:
            c["vendor"] = oui_lookup(mac)
        c["custom_name"] = custom_names.get(mac) or None

    # Record to history DB only when cache was actually refreshed
    global _history_last_ts
    cache_ts = max(
        _cache_leases.last_updated or 0,
        _cache_unifi.last_updated or 0,
        _cache_arp.last_updated or 0,
    )
    if cache_ts > _history_last_ts:
        try:
            record_seen(merged)
            _history_last_ts = cache_ts
        except Exception as e:
            logger.warning("History recording failed: %s", e)

    return merged


# ---------------------------------------------------------------------------
# FastAPI app
# ---------------------------------------------------------------------------

def _read_version() -> str:
    """Read the installed version, preferring the checkout this file lives in.

    Called at import time for the FastAPI metadata below, so it must never
    raise — an unreadable VERSION file degrades to "unknown" rather than
    taking down startup.
    """
    for candidate in (
        Path(__file__).parent.parent / "VERSION",
        Path("/opt/gwless/VERSION"),
    ):
        try:
            if candidate.exists():
                return candidate.read_text().strip()
        except OSError:
            continue
    return "unknown"


app = FastAPI(title="Gwless", description="DHCP & Network Client Dashboard", version=_read_version())

init_db()

# No CORS middleware — frontend is served from the same origin (StaticFiles mount).
# The browser's default same-origin policy protects all API endpoints.

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request as StarletteRequest

class _SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: StarletteRequest, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        return response

app.add_middleware(_SecurityHeadersMiddleware)

# ---------------------------------------------------------------------------
# Login (always on) and CSRF protection
# ---------------------------------------------------------------------------

_AUTH_EXEMPT = {"/api/auth/login", "/api/auth/status", "/api/auth/logout",
                "/api/version", "/api/update/info"}
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
# Every state-changing API call must carry this header. A page on another site
# can make the browser send a plain form post here, but it cannot add a custom
# header without a CORS preflight, which this app never answers.
CSRF_HEADER = "X-Gwless-Request"
_login_throttle = auth.LoginThrottle()


def _session_key() -> str:
    return CONFIG.get("app", {}).get("session_key", "")


def _set_session_cookie(resp: Response) -> None:
    resp.set_cookie(auth.SESSION_COOKIE, auth.make_token(_session_key()), httponly=True,
                    samesite="strict", max_age=auth.SESSION_LIFETIME, path="/")


class _AuthMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: StarletteRequest, call_next):
        path = request.url.path
        # Only /api/* is guarded: the page itself must load to show the login form.
        if not path.startswith("/api/"):
            return await call_next(request)
        if request.method not in _SAFE_METHODS and request.headers.get(CSRF_HEADER) != "1":
            return JSONResponse({"detail": f"Missing {CSRF_HEADER} header"}, status_code=403)
        if path in _AUTH_EXEMPT:
            return await call_next(request)
        issued = auth.check_token(_session_key(), request.cookies.get(auth.SESSION_COOKIE))
        if issued is None:
            return JSONResponse({"detail": "Not authenticated"}, status_code=401)
        response = await call_next(request)
        # Sliding session: hand out a fresh cookie once the current one is an hour old.
        if (time.time() - issued > auth.SESSION_REFRESH_AFTER
                and auth.SESSION_COOKIE not in response.headers.get("set-cookie", "")):
            _set_session_cookie(response)
        return response


app.add_middleware(_AuthMiddleware)

_VALID_SOURCE = {"sophos_only", "unifi_only", "both"}
_VALID_STATUS = {"online", "offline"}


def _require_secret(x_gwless_secret: Optional[str] = Header(None)) -> None:
    """FastAPI dependency: enforce X-Gwless-Secret when app.secret is configured."""
    secret = CONFIG.get("app", {}).get("secret", "")
    if not secret:
        return  # no secret configured — the login alone protects the API
    if not hmac.compare_digest((x_gwless_secret or "").encode(), secret.encode()):
        raise HTTPException(status_code=403, detail="Invalid or missing X-Gwless-Secret header")


@app.get("/api/auth/status")
async def auth_status(request: Request):
    authenticated = auth.check_token(_session_key(), request.cookies.get(auth.SESSION_COOKIE)) is not None
    return {"auth_enabled": True, "authenticated": authenticated}


@app.post("/api/auth/login")
async def auth_login(request: Request):
    addr = request.client.host if request.client else "unknown"
    wait = _login_throttle.retry_after(addr)
    if wait:
        return JSONResponse({"detail": f"Too many failed logins — try again in {wait} s"},
                            status_code=429, headers={"Retry-After": str(wait)})
    try:
        body = await request.json()
    except Exception:
        body = None
    if not isinstance(body, dict):
        body = {}
    username = str(body.get("username", ""))
    password = str(body.get("password", ""))
    app_cfg = CONFIG.get("app", {})
    user_ok = hmac.compare_digest(username.encode(), str(app_cfg.get("auth_username", "")).encode())
    pass_ok = await asyncio.to_thread(auth.verify_password, password, app_cfg.get("auth_password_hash", ""))
    if not (user_ok and pass_ok):
        _login_throttle.failed(addr)
        raise HTTPException(status_code=401, detail="Invalid credentials")
    _login_throttle.succeeded(addr)
    resp = JSONResponse({"status": "ok"})
    _set_session_cookie(resp)
    return resp


@app.post("/api/auth/logout")
async def auth_logout():
    resp = JSONResponse({"status": "ok"})
    resp.delete_cookie(auth.SESSION_COOKIE, path="/")
    return resp


@app.on_event("startup")
async def on_startup():
    log_level = CONFIG.get("app", {}).get("log_level", "info").upper()
    logging.basicConfig(
        level=getattr(logging, log_level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s — %(message)s",
    )
    sophos_host = CONFIG.get("sophos", {}).get("host", "")
    unifi_host  = CONFIG.get("unifi",  {}).get("host", "")
    logger.info(
        "Gwless %s starting — config: sophos.host=%r unifi.host=%r",
        _read_version(), sophos_host, unifi_host,
    )
    _start_poll_thread()
    _start_proxmox_thread()
    _start_arp_thread()
    if CONFIG.get("app", {}).get("oui_update_on_start", True):
        ensure_oui_db()


# ---------------------------------------------------------------------------
# Health + stats
# ---------------------------------------------------------------------------

@app.get("/api/version")
async def get_version():
    return {"version": _read_version()}


@app.get("/health")
async def health():
    sophos_status = "error" if _sophos_error else ("stale" if _cache_leases.is_stale else "ok")
    unifi_status  = "error" if _unifi_error  else ("stale" if _cache_unifi.is_stale  else "ok")
    return {
        "status": "ok",
        "sophos": sophos_status,
        "unifi":  unifi_status,
        # Raw error strings omitted — full details stay in server logs only
    }


@app.get("/api/stats")
async def get_stats():
    await _await_first_poll()
    clients    = _get_merged_clients()
    sophos_age = _cache_leases.age_seconds
    unifi_age  = _cache_unifi.age_seconds
    return {
        "total":       len(clients),
        "online":      sum(1 for c in clients if c.get("online")),
        "sophos_only": sum(1 for c in clients if c.get("source") == "sophos_only"),
        "unifi_only":  sum(1 for c in clients if c.get("source") == "unifi_only"),
        "both":        sum(1 for c in clients if c.get("source") == "both"),
        "sophos_stale": _cache_leases.is_stale,
        "unifi_stale":  _cache_unifi.is_stale,
        "sophos_age_seconds": round(sophos_age, 1) if sophos_age is not None else None,
        "unifi_age_seconds":  round(unifi_age,  1) if unifi_age  is not None else None,
        "sophos_last_updated": _cache_leases.last_updated,
        "unifi_last_updated":  _cache_unifi.last_updated,
        "sophos_error": _sophos_error,
        "unifi_error":  _unifi_error,
        "arp_error":    _arp_error,
        "proxmox_error": _proxmox_error,
    }


# ---------------------------------------------------------------------------
# Clients
# ---------------------------------------------------------------------------

@app.get("/api/clients")
async def get_clients(
    q:      Optional[str] = Query(None),
    vlan:   Optional[int] = Query(None),
    source: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
):
    if source and source not in _VALID_SOURCE:
        raise HTTPException(status_code=400, detail=f"Invalid source. Must be one of: {', '.join(sorted(_VALID_SOURCE))}")
    if status and status not in _VALID_STATUS:
        raise HTTPException(status_code=400, detail=f"Invalid status. Must be one of: {', '.join(sorted(_VALID_STATUS))}")

    await _await_first_poll()
    clients = _get_merged_clients()

    if q:
        q_lower = q.lower()
        clients = [
            c for c in clients
            if q_lower in (c.get("custom_name") or "").lower()
            or q_lower in (c.get("hostname") or "").lower()
            or q_lower in (c.get("ip")       or "").lower()
            or q_lower in (c.get("mac")      or "").lower()
            or q_lower in (c.get("vendor")   or "").lower()
        ]
    if vlan   is not None: clients = [c for c in clients if c.get("vlan") == vlan]
    if source:             clients = [c for c in clients if c.get("source") == source]
    if status == "online":  clients = [c for c in clients if c.get("online")]
    elif status == "offline": clients = [c for c in clients if not c.get("online")]

    return {
        "clients": clients,
        "total": len(clients),
        "sophos_stale": _cache_leases.is_stale,
        "unifi_stale":  _cache_unifi.is_stale,
        "sophos_age_seconds": round(_cache_leases.age_seconds, 1) if _cache_leases.age_seconds is not None else None,
        "unifi_age_seconds":  round(_cache_unifi.age_seconds,  1) if _cache_unifi.age_seconds  is not None else None,
        "arp_error": _arp_error,
        "proxmox_error": _proxmox_error,
        # Active leases come only from the syslog receiver.
        "syslog_enabled": bool(CONFIG.get("syslog", {}).get("enabled", False)),
    }


@app.get("/api/clients/{mac}")
async def get_client(mac: str):
    await _await_first_poll()
    normalized = normalize_mac(mac)
    for c in _get_merged_clients():
        if c.get("mac") == normalized:
            return c
    raise HTTPException(status_code=404, detail=f"Client {mac} not found")


@app.get("/api/scopes")
async def get_scopes():
    await _await_first_poll()
    sophos_cfg = _get_sophos_config()
    leases = _get_sophos_leases()
    from .sophos import get_scopes_summary
    scopes = get_scopes_summary(sophos_cfg.get("servers", []), leases)

    # Group static entries by scope so the modal doesn't rely on search-filtered state.clients
    statics_by_scope: dict = {}
    for entry in sophos_cfg.get("static_entries", []):
        sn = entry.get("scope_name", "")
        statics_by_scope.setdefault(sn, []).append({
            "mac":      entry.get("mac", ""),
            "ip":       entry.get("ip", ""),
            "hostname": entry.get("hostname", ""),
        })
    for scope in scopes:
        scope["statics"] = statics_by_scope.get(scope.get("name", ""), [])

    return {"scopes": scopes, "stale": _cache_sophos_cfg.is_stale, "last_updated": _cache_sophos_cfg.last_updated}


@app.get("/api/refresh", dependencies=[Depends(_require_secret)])
async def force_refresh():
    """Read UniFi and the Sophos XML API again now, and answer once done
    (at most 20 s), so the page's next load shows fresh data."""
    _arp_wakeup.set()
    _proxmox_wakeup.set()  # not waited for: guest names change seldom
    if _poll_thread is not None and _poll_thread.is_alive():
        await asyncio.to_thread(_wait_for_poll_round, 20)
    return {"status": "refreshed"}


@app.post("/api/oui/update", dependencies=[Depends(_require_secret)])
async def oui_update():
    """Re-download OUI database, trying IEEE CSV then maclookup.app."""
    loop = asyncio.get_event_loop()
    ok, msg = await loop.run_in_executor(_test_executor, download_oui_db)
    if not ok:
        raise HTTPException(500, msg)
    return {"status": "ok", "message": msg}


@app.get("/api/syslog/status")
async def syslog_status():
    """Return syslog receiver status and live lease count."""
    enabled = CONFIG.get("syslog", {}).get("enabled", False)
    if _syslog_receiver is None:
        return {"enabled": enabled, "running": False, "lease_count": 0,
                "messages_received": 0, "last_event_ts": None}
    return {
        "enabled": enabled,
        "running": _syslog_receiver.running,
        "port": _syslog_receiver.port,
        "bind_host": _syslog_receiver.bind_host,
        "lease_count": len(_syslog_receiver.get_leases()),
        "messages_received": _syslog_receiver.messages_received,
        "last_event_ts": _syslog_receiver.last_event_ts,
        "recent_raw": _syslog_receiver.get_recent_raw(),
        "recent_dhcp": _syslog_receiver.get_recent_dhcp(),
    }


# ---------------------------------------------------------------------------
# Config API
# ---------------------------------------------------------------------------

def _masked_config() -> dict:
    """Return config with passwords/secret replaced by a sentinel for the UI."""
    cfg = copy.deepcopy(CONFIG)
    MASKED = "••••••••"
    if cfg.get("sophos", {}).get("password"):
        cfg["sophos"]["password"] = MASKED
    if cfg.get("sophos", {}).get("api_password"):
        cfg["sophos"]["api_password"] = MASKED
    for key in _SNMP_SECRETS:
        if cfg.get("sophos", {}).get(key):
            cfg["sophos"][key] = MASKED
    if cfg.get("proxmox", {}).get("token_secret"):
        cfg["proxmox"]["token_secret"] = MASKED
    if cfg.get("unifi", {}).get("password"):
        cfg["unifi"]["password"] = MASKED
    if cfg.get("app", {}).get("secret"):
        cfg["app"]["secret"] = MASKED
    # The login is never sent out: the UI only offers to set a new password.
    cfg.setdefault("app", {}).pop("auth_password_hash", None)
    cfg["app"].pop("session_key", None)
    cfg["app"]["auth_password"] = ""
    # Set in code (environment, from Ansible): shown, but not changeable here.
    cfg["locked"] = env_config.locked_names()
    return cfg


@app.get("/api/config")
async def get_config():
    """Return current config with passwords masked."""
    return _masked_config()


class SophosConfig(BaseModel):
    host:               str  = ""
    api_port:           int  = 4444
    username:           str  = "admin"
    password:           str  = ""
    api_password:       str  = ""   # kept for backwards compat; falls back to password
    verify_ssl:         bool = False
    poll_interval_config: int = 300
    # The ARP table (hosts with a fixed IP) over SNMPv3, read-only
    snmp_enabled:       bool = False
    snmp_port:          int  = Field(161, ge=1, le=65535)
    snmp_username:      str  = ""
    snmp_auth_protocol: Literal["SHA256", "SHA512", "MD5"] = "SHA256"
    snmp_auth_password: str  = ""
    snmp_priv_protocol: Literal["AES", "DES", "none"] = "AES"
    snmp_priv_password: str  = ""


# SNMPv3 passwords: masked for the page, kept when it sends the mask back.
_SNMP_SECRETS = ("snmp_auth_password", "snmp_priv_password")


class UniFiConfig(BaseModel):
    host:         str  = ""
    port:         int  = 443
    username:     str  = ""
    password:     str  = ""
    site:         str  = "default"
    verify_ssl:   bool = False
    poll_interval: int = 30


class ProxmoxConfig(BaseModel):
    """Names of VMs and containers, by MAC (API token with VM.Audit on /vms)."""
    host:         str  = ""      # address or https://host:8006
    token_id:     str  = ""      # user@realm!tokenname
    token_secret: str  = ""
    verify_ssl:   bool = False


class AppConfig(BaseModel):
    port:               int  = 8080
    log_level:          str  = "info"
    oui_update_on_start: bool = True
    secret:             str  = ""
    auth_username:      str  = ""
    auth_password:      str  = ""   # a new login password; blank keeps the current one


class SyslogConfig(BaseModel):
    enabled:   bool = False
    port:      int  = 514
    bind_host: str  = "0.0.0.0"


class ConfigPayload(BaseModel):
    sophos: SophosConfig = SophosConfig()
    unifi:  UniFiConfig  = UniFiConfig()
    app:    AppConfig    = AppConfig()
    syslog: SyslogConfig = SyslogConfig()
    proxmox: ProxmoxConfig = ProxmoxConfig()


def _validated_mac(v: str) -> str:
    mac = normalize_mac(v)
    if len(mac) != 17:
        raise ValueError("not a valid MAC address")
    return mac


class ReservePayload(BaseModel):
    server_name: str
    mac: str
    ip: str
    hostname: str = ""

    # These values end up in a full <Set> of the DHCP server on Sophos, so
    # reject malformed input here rather than relying on the firewall to.
    @field_validator("mac")
    @classmethod
    def check_mac(cls, v: str) -> str:
        return _validated_mac(v)

    @field_validator("ip")
    @classmethod
    def check_ip(cls, v: str) -> str:
        try:
            return str(ipaddress.IPv4Address(v.strip()))
        except ValueError:
            raise ValueError("not a valid IPv4 address") from None


class UnreservePayload(BaseModel):
    server_name: str
    mac: str

    @field_validator("mac")
    @classmethod
    def check_mac(cls, v: str) -> str:
        return _validated_mac(v)


MASKED_SENTINEL = "••••••••"


@app.post("/api/config", dependencies=[Depends(_require_secret)])
async def save_config(payload: ConfigPayload, response: Response):
    """
    Save configuration. Password fields containing the masked sentinel are
    kept from the existing config (not overwritten).
    """
    global CONFIG

    new_cfg = payload.model_dump() if hasattr(payload, "model_dump") else payload.dict()

    # Preserve existing passwords if the UI sent back the masked sentinel
    def _keep_if_masked(new_val: str, section: str, key: str) -> str:
        if new_val == MASKED_SENTINEL:
            return CONFIG.get(section, {}).get(key, "")
        return new_val

    new_cfg["sophos"]["password"]     = _keep_if_masked(new_cfg["sophos"]["password"],     "sophos", "password")
    new_cfg["sophos"]["api_password"] = _keep_if_masked(new_cfg["sophos"]["api_password"], "sophos", "api_password")
    for key in _SNMP_SECRETS:
        new_cfg["sophos"][key] = _keep_if_masked(new_cfg["sophos"][key], "sophos", key)
    new_cfg["proxmox"]["token_secret"] = _keep_if_masked(new_cfg["proxmox"]["token_secret"], "proxmox", "token_secret")
    new_cfg["unifi"]["password"]      = _keep_if_masked(new_cfg["unifi"]["password"],      "unifi",  "password")
    new_cfg["app"]["secret"]          = _keep_if_masked(new_cfg["app"]["secret"],          "app",    "secret")

    # Login: the hash and session key never travel to the UI, so carry them
    # over; a non-blank password field sets a new password.
    cur_app = CONFIG.get("app", {})
    new_password = new_cfg["app"].pop("auth_password", "")
    if new_password == MASKED_SENTINEL:
        new_password = ""
    if new_password and env_config.login_password():
        raise HTTPException(409, "The login password is set in code (GWLESS_PASSWORD): change it there")
    if new_password and len(new_password) < auth.MIN_PASSWORD_LENGTH:
        raise HTTPException(400, f"The login password must be at least {auth.MIN_PASSWORD_LENGTH} characters")
    new_cfg["app"]["auth_username"] = (new_cfg["app"]["auth_username"].strip()
                                       or cur_app.get("auth_username") or auth.DEFAULT_USERNAME)
    new_cfg["app"]["auth_password_hash"] = cur_app.get("auth_password_hash", "")
    new_cfg["app"]["session_key"]        = cur_app.get("session_key", "")
    if new_password:
        auth.set_password(new_cfg, new_password)
    auth.ensure_credentials(new_cfg)

    env_config.apply(new_cfg)  # what is set in code stays as it is
    _save_config(new_cfg)
    CONFIG = new_cfg
    _rebuild_caches()  # also clears the source errors
    _start_syslog_if_enabled()
    _arp_wakeup.set()  # read the ARP table again with the new settings
    if new_password:
        # The new password signed every session out; keep this one signed in.
        _set_session_cookie(response)
        auth.remove_initial_password(_config_path().parent)

    return {"status": "saved"}


# ---------------------------------------------------------------------------
# Connection test endpoints
# Each accepts an optional inline config body so the UI can test before saving.
# Password fields containing the masked sentinel fall back to the saved config.
# ---------------------------------------------------------------------------

def _fill_saved_secrets(d: dict, section: str, keys: tuple[str, ...]) -> dict:
    """Replace masked password fields with the saved ones — but only for the
    saved host, so a test can never send a saved password somewhere else."""
    saved = CONFIG.get(section, {})
    for key in keys:
        if d.get(key) != MASKED_SENTINEL:
            continue
        if (d.get("host") or "").strip().lower() != (saved.get("host") or "").strip().lower():
            raise HTTPException(400, "Enter the password again to test a host other than the saved one")
        d[key] = saved.get(key, "")
    return d


def _resolve_sophos_cfg(body: Optional[SophosConfig]) -> dict:
    if body is None:
        return CONFIG["sophos"]
    return _fill_saved_secrets(body.dict(), "sophos", ("password", "api_password", *_SNMP_SECRETS))


def _resolve_unifi_cfg(body: Optional[UniFiConfig]) -> dict:
    if body is None:
        return CONFIG["unifi"]
    return _fill_saved_secrets(body.dict(), "unifi", ("password",))


@app.post("/api/test/sophos-api", dependencies=[Depends(_require_secret)])
async def test_sophos_api(body: Optional[SophosConfig] = None):
    """Test Sophos XML API connectivity. Accepts inline config or uses saved config."""
    cfg = _resolve_sophos_cfg(body)
    try:
        from .sophos import fetch_dhcp_server_config
        result = fetch_dhcp_server_config(cfg)
        server_count = len(result.get("servers", []))
        static_count = len(result.get("static_entries", []))
        return {"ok": True, "message": f"Connected — {server_count} DHCP server(s), {static_count} static reservation(s)"}
    except Exception as e:
        return {"ok": False, "message": str(e)}


@app.post("/api/test/unifi", dependencies=[Depends(_require_secret)])
async def test_unifi(body: Optional[UniFiConfig] = None):
    """Test UniFi API connectivity. Accepts inline config or uses saved config."""
    cfg = _resolve_unifi_cfg(body)
    try:
        from .unifi import UniFiClient
        host = cfg.get("host", "")
        if host and not host.startswith("http"):
            host = f"https://{host}:{cfg.get('port', 443)}"
        client = UniFiClient({**cfg, "host": host})
        clients = client.fetch_clients()
        return {"ok": True, "message": f"Connected — {len(clients)} active client(s)"}
    except Exception as e:
        return {"ok": False, "message": str(e)}


# ---------------------------------------------------------------------------
# Version + Changelog
# ---------------------------------------------------------------------------

def _version_tuple(v: str):
    """Convert 'v0.1.4' or '0.1.4' to (0, 1, 4) for comparison."""
    return tuple(int(x) for x in v.strip().lstrip("v").split("."))


def _read_changelog(max_entries: int = 3) -> str:
    """Return the first *max_entries* changelog sections as plain text."""
    for candidate in [
        Path(__file__).parent.parent / "CHANGELOG.md",
        Path("/opt/gwless/CHANGELOG.md"),
    ]:
        if candidate.exists():
            text = candidate.read_text()
            # Split on section headers (## v...) and return first max_entries
            import re
            sections = re.split(r'(?=^## v)', text, flags=re.MULTILINE)
            return "\n".join(s.strip() for s in sections[:max_entries] if s.strip())
    return ""


@app.get("/api/update/info")
async def update_info():
    """Return current version, recent changelog entries and who updates gwless."""
    return {
        "version": _read_version(),
        "changelog": _read_changelog(max_entries=3),
        # Set when installed and updated from outside (Ansible): the page
        # then hides its update buttons.
        "managed": paths.MANAGED or None,
    }


def _refuse_when_managed() -> None:
    """The in-app updates would fight whoever installs gwless (Ansible)."""
    if paths.MANAGED:
        raise HTTPException(
            status_code=409,
            detail=f"Gwless is installed and updated by {paths.MANAGED}, not from the page.",
        )


@app.get("/api/update/check")
async def update_check():
    """Compare installed version with the latest GitHub release; fetch its changelog.

    Updates come from releases, never from main: update.sh installs the latest
    release's tarball after checking it against the release's .sha256.
    """
    import urllib.request
    import re as _re
    current = _read_version()
    try:
        # GitHub answers /releases/latest with a redirect to the latest release's
        # tag, which needs no API call (and so meets no API rate limit).
        req = urllib.request.Request(
            "https://github.com/jonaskul/gwless/releases/latest", method="HEAD")
        with urllib.request.urlopen(req, timeout=5) as resp:
            final = resp.geturl()
        if "/releases/tag/" not in final:
            raise RuntimeError("no release published yet")
        tag = final.rsplit("/releases/tag/", 1)[1].strip("/")
        latest = tag.removeprefix("v")
        base = f"https://raw.githubusercontent.com/jonaskul/gwless/{tag}"
        try:
            with urllib.request.urlopen(f"{base}/CHANGELOG.md", timeout=5) as resp:
                cl_text = resp.read().decode()
            sections = _re.split(r'(?=^## v)', cl_text, flags=_re.MULTILINE)
            remote_changelog = "\n".join(s.strip() for s in sections[:5] if s.strip())
        except Exception:
            remote_changelog = ""
    except Exception as exc:
        return {"current": current, "latest": None, "up_to_date": None, "error": str(exc)}
    return {
        "current": current,
        "latest": latest,
        "up_to_date": _version_tuple(current) >= _version_tuple(latest),
        "remote_changelog": remote_changelog,
    }


# ---------------------------------------------------------------------------
# Streaming (SSE) test endpoints — live log output
# ---------------------------------------------------------------------------

def _make_sse_response(sync_fn):
    """
    Wraps a sync diagnostic function (signature: fn(log_fn)) in an SSE StreamingResponse.
    log_fn(msg, level, **kw) is injected and bridges sync→async via asyncio.Queue.
    """
    async def generate():
        loop = asyncio.get_event_loop()
        queue: asyncio.Queue = asyncio.Queue()

        def log_fn(msg, level="info", **kw):
            loop.call_soon_threadsafe(queue.put_nowait, {"msg": msg, "level": level, **kw})

        async def run():
            try:
                await loop.run_in_executor(_test_executor, lambda: sync_fn(log_fn))
            except Exception as e:
                log_fn(str(e), "err", final=True, ok=False)
            finally:
                loop.call_soon_threadsafe(queue.put_nowait, None)

        asyncio.create_task(run())

        while True:
            item = await queue.get()
            if item is None:
                break
            yield f"data: {json.dumps(item)}\n\n"

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/api/test/sophos-api/stream", dependencies=[Depends(_require_secret)])
async def test_sophos_api_stream(body: Optional[SophosConfig] = None):
    from .sophos import diagnose_api
    cfg = _resolve_sophos_cfg(body)
    return _make_sse_response(lambda log_fn: diagnose_api(cfg, log_fn))


@app.post("/api/test/proxmox/stream", dependencies=[Depends(_require_secret)])
async def test_proxmox_stream(body: Optional[ProxmoxConfig] = None):
    from .proxmox import diagnose
    cfg = CONFIG.get("proxmox", {}) if body is None else _fill_saved_secrets(
        body.model_dump(), "proxmox", ("token_secret",))
    return _make_sse_response(lambda log_fn: diagnose(dict(cfg), log_fn))


@app.post("/api/test/sophos-snmp/stream", dependencies=[Depends(_require_secret)])
async def test_sophos_snmp_stream(body: Optional[SophosConfig] = None):
    from .snmp_arp import diagnose_snmp
    cfg = _resolve_sophos_cfg(body)
    return _make_sse_response(lambda log_fn: diagnose_snmp(cfg, log_fn))


async def _refresh_after_change() -> None:
    """Read the reservations again (poll thread) before the page reloads."""
    if _poll_thread is not None and _poll_thread.is_alive():
        await asyncio.to_thread(_wait_for_poll_round, 20)


@app.post("/api/sophos/dhcp/reserve", dependencies=[Depends(_require_secret)])
async def sophos_dhcp_reserve(body: ReservePayload):
    """Create a static DHCP reservation on the Sophos firewall."""
    from .sophos import create_static_reservation
    cfg = dict(CONFIG.get("sophos", {}))
    loop = asyncio.get_event_loop()
    try:
        result = await loop.run_in_executor(
            _test_executor,
            lambda: create_static_reservation(cfg, body.server_name, body.mac, body.ip, body.hostname)
        )
        if result.get("ok"):
            _cache_leases.invalidate()
            await _refresh_after_change()
        return result
    except Exception as e:
        return {"ok": False, "message": str(e)}


@app.post("/api/sophos/dhcp/unreserve", dependencies=[Depends(_require_secret)])
async def sophos_dhcp_unreserve(body: UnreservePayload):
    """Remove a static DHCP reservation from the Sophos firewall."""
    from .sophos import remove_static_reservation
    cfg = dict(CONFIG.get("sophos", {}))
    loop = asyncio.get_event_loop()
    try:
        result = await loop.run_in_executor(
            _test_executor,
            lambda: remove_static_reservation(cfg, body.server_name, body.mac)
        )
        if result.get("ok"):
            _cache_leases.invalidate()
            await _refresh_after_change()
        return result
    except Exception as e:
        return {"ok": False, "message": str(e)}


@app.post("/api/test/unifi/stream", dependencies=[Depends(_require_secret)])
async def test_unifi_stream(body: Optional[UniFiConfig] = None):
    from .unifi import UniFiClient
    cfg = _resolve_unifi_cfg(body)
    host = cfg.get("host", "")
    if host and not host.startswith("http"):
        host = f"https://{host}:{cfg.get('port', 443)}"
    merged = {**cfg, "host": host}
    return _make_sse_response(lambda log_fn: UniFiClient(merged).diagnose(log_fn))


# ---------------------------------------------------------------------------
# Backup / restore
# ---------------------------------------------------------------------------

# Every secret in config.yaml: left out of a "no passwords" backup, and kept
# from the running config by a "keep passwords" restore.
_SECRET_KEYS = [
    ("sophos", "password"), ("sophos", "api_password"), ("unifi", "password"),
    ("sophos", "snmp_auth_password"), ("sophos", "snmp_priv_password"),
    ("proxmox", "token_secret"),
    ("app", "secret"), ("app", "auth_password_hash"), ("app", "session_key"),
]
# The dashboard login: a restore never changes it, so restoring an old or
# foreign backup can never lock you out.
_LOGIN_KEYS = [("app", "auth_username"), ("app", "auth_password_hash"), ("app", "session_key")]


@app.get("/api/backup", dependencies=[Depends(_require_secret)])
async def backup_download(skip_passwords: bool = False):
    """Create a ZIP of config.yaml + history.db and return as file download.

    If skip_passwords=true password fields are stripped from config.yaml in the ZIP.
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        # The running config is what config.yaml holds (every change is saved).
        cfg_data = env_config.for_disk(CONFIG)  # never what is set in code
        if skip_passwords:
            for section, key in _SECRET_KEYS + [("app", "auth_password")]:
                if isinstance(cfg_data.get(section), dict):
                    cfg_data[section].pop(key, None)
        zf.writestr("config.yaml", yaml.dump(cfg_data, default_flow_style=False, allow_unicode=True))
        # Snapshot through SQLite: a plain file copy misses writes still in the WAL.
        zf.writestr("history.db", history.backup_bytes())
    buf.seek(0)
    date_str = datetime.now().strftime("%Y%m%d-%H%M")
    suffix = "-no-passwords" if skip_passwords else ""
    return Response(
        content=buf.read(),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="gwless-backup-{date_str}{suffix}.zip"'},
    )


@app.post("/api/restore", dependencies=[Depends(_require_secret)])
async def backup_restore(file: UploadFile = File(...), skip_passwords: bool = False):
    """Accept a backup ZIP, restore config.yaml and/or history.db from it.

    If skip_passwords=true the current passwords are preserved after restore.
    """
    data = await file.read()
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise HTTPException(400, "Not a valid zip file")

    names = zf.namelist()
    if "config.yaml" not in names and "history.db" not in names:
        raise HTTPException(400, "Zip does not contain config.yaml or history.db")

    # Validate everything before touching anything, so a bad backup can never
    # leave the install half-restored.
    cfg_bytes = db_bytes = None
    new_cfg: dict = {}
    if "config.yaml" in names:
        cfg_bytes = zf.read("config.yaml")
        try:
            new_cfg = yaml.safe_load(cfg_bytes)
        except yaml.YAMLError as e:
            raise HTTPException(400, f"config.yaml in backup is not valid YAML: {e}")
        if not isinstance(new_cfg, dict) or not new_cfg:
            raise HTTPException(400, "config.yaml in backup is empty or not a mapping")
    if "history.db" in names:
        db_bytes = zf.read("history.db")
        try:
            history.validate_backup(db_bytes)
        except ValueError as e:
            raise HTTPException(400, str(e))

    if cfg_bytes is not None:
        # A partial or hand-edited backup still gets every section.
        for section in ("sophos", "unifi", "app", "syslog"):
            if not isinstance(new_cfg.get(section), dict):
                new_cfg[section] = {}
        keep = _LOGIN_KEYS + (_SECRET_KEYS if skip_passwords else [])
        for section, key in keep:
            if not isinstance(new_cfg.get(section), dict):
                new_cfg[section] = {}
            value = CONFIG.get(section, {}).get(key)
            if value:
                new_cfg[section][key] = value
        if not isinstance(new_cfg.get("app"), dict):
            new_cfg["app"] = {}
        for legacy in ("auth_enabled", "auth_password"):
            new_cfg["app"].pop(legacy, None)
        auth.ensure_credentials(new_cfg)
        env_config.apply(new_cfg)  # what is set in code stays as it is
        _save_config(new_cfg)
        CONFIG.clear()
        CONFIG.update(new_cfg)
        _rebuild_caches()
        logger.info("Config restored from backup (skip_passwords=%s)", skip_passwords)

    if db_bytes is not None:
        try:
            history.restore_db(db_bytes)
        except ValueError as e:  # validated above; only a race could get here
            raise HTTPException(400, str(e))

    restored = [n for n in ["config.yaml", "history.db"] if n in names]
    return {"ok": True, "restored": restored}


# ---------------------------------------------------------------------------
# History endpoints
# ---------------------------------------------------------------------------

@app.get("/api/history/device/{mac}")
async def history_device(mac: str):
    """Return first/last seen and event log for a specific MAC address."""
    return get_device(normalize_mac(mac))


@app.get("/api/history/events")
async def history_events(limit: int = Query(100, le=500)):
    """Return the most recent events across all devices."""
    return {"events": get_recent_events(limit)}


@app.patch("/api/device/{mac}/name", dependencies=[Depends(_require_secret)])
async def set_device_name(mac: str, body: dict = Body(...)):
    """Set a custom display name for a device."""
    name = (body.get("name") or "").strip()[:64]
    set_custom_name(normalize_mac(mac), name)
    return {"ok": True}


@app.delete("/api/device/{mac}/name", dependencies=[Depends(_require_secret)])
async def clear_device_name(mac: str):
    """Clear the custom display name for a device."""
    set_custom_name(normalize_mac(mac), "")
    return {"ok": True}


# ---------------------------------------------------------------------------
# Restart endpoint
# ---------------------------------------------------------------------------

@app.post("/api/restart", dependencies=[Depends(_require_secret)])
async def restart_service():
    """Schedule a service restart and return immediately."""
    async def _restart():
        await asyncio.sleep(0.3)
        if paths.MANAGED:
            # Not root there: stop cleanly, and systemd (Restart=always)
            # starts it again.
            os.kill(os.getpid(), signal.SIGTERM)
        else:
            subprocess.Popen(["systemctl", "restart", "gwless"])
    asyncio.create_task(_restart())
    return {"ok": True}


# ---------------------------------------------------------------------------
# Update endpoint — downloads latest code from GitHub, restarts service
# ---------------------------------------------------------------------------

@app.post("/api/update/apply", dependencies=[Depends(_require_secret), Depends(_refuse_when_managed)])
async def update_apply():
    """Run update.sh inside the container and stream output as SSE."""
    script = Path(__file__).parent.parent / "update.sh"

    async def generate():
        loop = asyncio.get_event_loop()
        queue: asyncio.Queue = asyncio.Queue()

        def run():
            try:
                proc = subprocess.Popen(
                    ["bash", str(script)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                )
                for line in proc.stdout:
                    line = line.rstrip()
                    if line:
                        loop.call_soon_threadsafe(
                            queue.put_nowait, {"msg": line, "level": "info"}
                        )
                proc.wait()
                if proc.returncode != 0:
                    loop.call_soon_threadsafe(
                        queue.put_nowait,
                        {"msg": f"Update failed (exit code {proc.returncode})", "level": "err", "final": True, "ok": False},
                    )
                else:
                    loop.call_soon_threadsafe(
                        queue.put_nowait,
                        {"msg": "Service is restarting…", "level": "ok", "final": True, "ok": True, "restarting": True},
                    )
            except Exception as e:
                loop.call_soon_threadsafe(
                    queue.put_nowait, {"msg": str(e), "level": "err", "final": True, "ok": False}
                )
            finally:
                loop.call_soon_threadsafe(queue.put_nowait, None)

        async def _run():
            await loop.run_in_executor(_test_executor, run)

        asyncio.create_task(_run())

        while True:
            item = await queue.get()
            if item is None:
                break
            yield f"data: {json.dumps(item)}\n\n"

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/api/update/os", dependencies=[Depends(_require_secret), Depends(_refuse_when_managed)])
async def update_os():
    """Run apt-get update + upgrade inside the container and stream output as SSE."""

    async def generate():
        loop = asyncio.get_event_loop()
        queue: asyncio.Queue = asyncio.Queue()

        def run():
            try:
                env = {"DEBIAN_FRONTEND": "noninteractive", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
                proc = subprocess.Popen(
                    ["bash", "-c", "apt-get update && apt-get upgrade -y -o Dpkg::Options::='--force-confold'"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    env=env,
                )
                for line in proc.stdout:
                    line = line.rstrip()
                    if line:
                        loop.call_soon_threadsafe(
                            queue.put_nowait, {"msg": line, "level": "info"}
                        )
                proc.wait()
                if proc.returncode != 0:
                    loop.call_soon_threadsafe(
                        queue.put_nowait,
                        {"msg": f"OS update failed (exit code {proc.returncode})", "level": "err", "final": True, "ok": False},
                    )
                else:
                    loop.call_soon_threadsafe(
                        queue.put_nowait,
                        {"msg": "OS packages up to date.", "level": "ok", "final": True, "ok": True},
                    )
            except Exception as e:
                loop.call_soon_threadsafe(
                    queue.put_nowait, {"msg": str(e), "level": "err", "final": True, "ok": False}
                )
            finally:
                loop.call_soon_threadsafe(queue.put_nowait, None)

        async def _run():
            await loop.run_in_executor(_test_executor, run)

        asyncio.create_task(_run())

        while True:
            item = await queue.get()
            if item is None:
                break
            yield f"data: {json.dumps(item)}\n\n"

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ---------------------------------------------------------------------------
# Static frontend — mount LAST so /api/* routes are not shadowed
# ---------------------------------------------------------------------------

_frontend_dir = Path(__file__).parent.parent / "frontend"
if _frontend_dir.exists():
    app.mount("/", StaticFiles(directory=str(_frontend_dir), html=True), name="frontend")
else:
    logger.warning("Frontend directory not found at %s", _frontend_dir)
