"""
Dashboard login: password hashing, signed session tokens and login throttling.

The dashboard always requires a login. The admin password is stored only as a
scrypt hash (app.auth_password_hash); session cookies are HMAC-signed with
app.session_key, so they survive a restart and all of them end when the
password changes (the key is rotated with it).

Getting back in is always possible from the Proxmox host, which has root in the
container: `pct exec <CTID> -- bash /opt/gwless/reset-password.sh`.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Optional

SESSION_COOKIE = "gwless_sid"
SESSION_LIFETIME = 86400          # 24 h, sliding
SESSION_REFRESH_AFTER = 3600      # re-issue the cookie once it is an hour old
DEFAULT_USERNAME = "admin"
MIN_PASSWORD_LENGTH = 8
INITIAL_PASSWORD_FILE = "initial-admin-password"

# scrypt cost: ~16 MiB and well under 100 ms per check on a small LXC.
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2 ** 14, 8, 1


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32)
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${_b64(salt)}${_b64(dk)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, want = stored.split("$")
        if scheme != "scrypt":
            return False
        dk = hashlib.scrypt(password.encode(), salt=_unb64(salt), n=int(n), r=int(r), p=int(p),
                            dklen=len(_unb64(want)))
    except (ValueError, TypeError, AttributeError):
        return False
    return hmac.compare_digest(dk, _unb64(want))


def new_password() -> str:
    return secrets.token_urlsafe(12)  # 16 characters


def new_session_key() -> str:
    return secrets.token_hex(32)


# ---------------------------------------------------------------------------
# Session tokens: "<expiry>.<issued>.<nonce>.<hmac>"
# ---------------------------------------------------------------------------

def _sign(key: str, payload: str) -> str:
    return hmac.new(key.encode(), payload.encode(), hashlib.sha256).hexdigest()


def make_token(key: str, now: Optional[float] = None) -> str:
    now = int(now if now is not None else time.time())
    payload = f"{now + SESSION_LIFETIME}.{now}.{secrets.token_hex(8)}"
    return f"{payload}.{_sign(key, payload)}"


def check_token(key: str, token: Optional[str], now: Optional[float] = None) -> Optional[int]:
    """Return the token's issue time if it is valid, else None."""
    if not key or not token:
        return None
    try:
        exp, issued, nonce, sig = token.split(".")
        payload = f"{exp}.{issued}.{nonce}"
        if not hmac.compare_digest(sig, _sign(key, payload)):
            return None
        if (now if now is not None else time.time()) > int(exp):
            return None
        return int(issued)
    except (ValueError, AttributeError):
        return None


# ---------------------------------------------------------------------------
# Login throttling: per client address, in memory
# ---------------------------------------------------------------------------

class LoginThrottle:
    """After MAX_FAILURES failed logins within WINDOW seconds, an address waits
    until the oldest of them is WINDOW seconds old. Other addresses (and the
    console reset) are never affected, so this cannot lock the owner out."""

    MAX_FAILURES = 5
    WINDOW = 300

    def __init__(self) -> None:
        self._fails: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def _trim(self, q: deque, now: float) -> None:
        while q and now - q[0] > self.WINDOW:
            q.popleft()

    def retry_after(self, addr: str, now: Optional[float] = None) -> int:
        now = now if now is not None else time.time()
        with self._lock:
            q = self._fails[addr]
            self._trim(q, now)
            if len(q) < self.MAX_FAILURES:
                return 0
            return max(1, int(self.WINDOW - (now - q[0])) + 1)

    def failed(self, addr: str, now: Optional[float] = None) -> None:
        now = now if now is not None else time.time()
        with self._lock:
            q = self._fails[addr]
            self._trim(q, now)
            q.append(now)

    def succeeded(self, addr: str) -> None:
        with self._lock:
            self._fails.pop(addr, None)

    def clear(self) -> None:
        with self._lock:
            self._fails.clear()


# ---------------------------------------------------------------------------
# Credentials in config
# ---------------------------------------------------------------------------

def ensure_credentials(cfg: dict) -> tuple[bool, Optional[str]]:
    """Make sure cfg has a username, a password hash and a session key.

    Migrates configs from before v0.4.0: a plaintext app.auth_password that was
    in use (auth_enabled true) becomes its hash, so the same login keeps
    working. A config without a usable password gets a new random one, which is
    returned so the caller can show it. Returns (changed, new_password).
    """
    app = cfg.setdefault("app", {})
    changed = False
    created = None

    had_old_keys = "auth_enabled" in app or "auth_password" in app
    was_enabled = bool(app.pop("auth_enabled", False))
    plain = app.pop("auth_password", None)
    if had_old_keys:
        changed = True
    if not app.get("auth_password_hash"):
        if plain and was_enabled:
            app["auth_password_hash"] = hash_password(plain)
        else:
            created = new_password()
            app["auth_password_hash"] = hash_password(created)
            # An unused old username goes with its password.
            if not was_enabled:
                app["auth_username"] = DEFAULT_USERNAME
        changed = True
    if not (app.get("auth_username") or "").strip():
        app["auth_username"] = DEFAULT_USERNAME
        changed = True
    if not app.get("session_key"):
        app["session_key"] = new_session_key()
        changed = True
    return changed, created


def set_password(cfg: dict, password: str) -> None:
    """Set a new admin password and end every existing session."""
    app = cfg.setdefault("app", {})
    app["auth_password_hash"] = hash_password(password)
    app["session_key"] = new_session_key()
    app.pop("auth_password", None)


def write_initial_password(directory: Path, username: str, password: str) -> Path:
    path = directory / INITIAL_PASSWORD_FILE
    tmp = path.with_suffix(".tmp")
    tmp.write_text(f"username: {username}\npassword: {password}\n")
    tmp.chmod(0o600)
    tmp.replace(path)
    return path


def remove_initial_password(directory: Path) -> None:
    try:
        (directory / INITIAL_PASSWORD_FILE).unlink()
    except FileNotFoundError:
        pass
