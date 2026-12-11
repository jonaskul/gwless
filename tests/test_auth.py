"""
Login, CSRF and lock-out safety: the dashboard always requires a login, and
there is always a way back in.
"""
import io
import zipfile

import pytest
import yaml
from fastapi.testclient import TestClient

from tests.test_api import CSRF, PASSWORD, client, main  # noqa: F401  (fixture)
import backend.auth as auth
import backend.reset_password as reset_password


def _zip_bytes(**files) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Passwords and tokens
# ---------------------------------------------------------------------------

def test_password_hash_round_trip():
    h = auth.hash_password("s3cret-pass")
    assert "s3cret-pass" not in h
    assert auth.verify_password("s3cret-pass", h)
    assert not auth.verify_password("wrong", h)
    assert not auth.verify_password("s3cret-pass", "")
    assert not auth.verify_password("s3cret-pass", "garbage$1$2")


def test_tokens_expire_and_cannot_be_forged():
    key = auth.new_session_key()
    t = auth.make_token(key, now=1000)
    assert auth.check_token(key, t, now=1001) == 1000
    assert auth.check_token(key, t, now=1000 + auth.SESSION_LIFETIME + 1) is None
    assert auth.check_token(auth.new_session_key(), t, now=1001) is None
    exp, issued, nonce, sig = t.split(".")
    assert auth.check_token(key, f"{int(exp) + 9999}.{issued}.{nonce}.{sig}", now=1001) is None
    assert auth.check_token(key, "junk", now=1001) is None
    assert auth.check_token("", t, now=1001) is None


def test_throttle_blocks_one_address_for_a_while():
    th = auth.LoginThrottle()
    for _ in range(th.MAX_FAILURES):
        th.failed("10.0.0.9", now=100)
    assert th.retry_after("10.0.0.9", now=101) > 0
    assert th.retry_after("10.0.0.10", now=101) == 0      # others unaffected
    assert th.retry_after("10.0.0.9", now=100 + th.WINDOW + 1) == 0


# ---------------------------------------------------------------------------
# Migration from configs before login was mandatory
# ---------------------------------------------------------------------------

def test_login_that_was_in_use_keeps_working():
    cfg = {"app": {"auth_enabled": True, "auth_username": "jonas", "auth_password": "old-pass"}}
    changed, created = auth.ensure_credentials(cfg)
    assert changed and created is None
    assert cfg["app"]["auth_username"] == "jonas"
    assert auth.verify_password("old-pass", cfg["app"]["auth_password_hash"])
    assert "auth_password" not in cfg["app"] and "auth_enabled" not in cfg["app"]


def test_unused_old_login_is_replaced_by_a_new_one():
    cfg = {"app": {"auth_enabled": False, "auth_username": "x", "auth_password": "forgotten"}}
    changed, created = auth.ensure_credentials(cfg)
    assert created and cfg["app"]["auth_username"] == "admin"
    assert auth.verify_password(created, cfg["app"]["auth_password_hash"])


def test_a_complete_login_is_left_alone():
    cfg = {"app": {"auth_username": "a", "auth_password_hash": auth.hash_password("p" * 8),
                   "session_key": "k"}}
    assert auth.ensure_credentials(cfg) == (False, None)


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------

def test_api_needs_a_login_but_the_page_and_version_do_not(client):
    anon = TestClient(main.app, headers=CSRF)
    assert anon.get("/api/config").status_code == 401
    assert anon.get("/api/backup").status_code == 401
    assert anon.post("/api/restart").status_code == 401
    assert anon.get("/").status_code == 200
    assert anon.get("/api/version").status_code == 200
    assert anon.get("/api/auth/status").json() == {"auth_enabled": True, "authenticated": False}


def test_state_changing_calls_need_the_csrf_header(client):
    bare = TestClient(main.app)
    bare.cookies = client.cookies
    # e.g. a form on another site posting a backup to restore
    r = bare.post("/api/restore", files={"file": ("b.zip", b"x", "application/zip")})
    assert r.status_code == 403
    assert bare.post("/api/auth/login", json={"username": "admin", "password": PASSWORD}).status_code == 403
    assert bare.get("/api/clients").status_code == 200  # reads need no header


def test_too_many_failed_logins_are_throttled(client):
    anon = TestClient(main.app, headers=CSRF)
    for _ in range(auth.LoginThrottle.MAX_FAILURES):
        assert anon.post("/api/auth/login", json={"username": "admin", "password": "no"}).status_code == 401
    r = anon.post("/api/auth/login", json={"username": "admin", "password": PASSWORD})
    assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0


def test_config_never_sends_the_login_out(client):
    app = client.get("/api/config").json()["app"]
    assert "auth_password_hash" not in app and "session_key" not in app
    assert app["auth_password"] == ""


def test_changing_the_password_keeps_this_session(client):
    cfg = client.get("/api/config").json()
    cfg["app"]["auth_password"] = "short"
    assert client.post("/api/config", json=cfg).status_code == 400
    cfg["app"]["auth_password"] = "a-new-password"
    assert client.post("/api/config", json=cfg).status_code == 200
    assert client.get("/api/clients").status_code == 200       # still signed in
    anon = TestClient(main.app, headers=CSRF)
    assert anon.post("/api/auth/login", json={"username": "admin", "password": PASSWORD}).status_code == 401
    assert anon.post("/api/auth/login", json={"username": "admin", "password": "a-new-password"}).status_code == 200


def test_saving_settings_without_a_password_keeps_the_login(client):
    before = dict(main.CONFIG["app"])
    cfg = client.get("/api/config").json()
    cfg["app"]["auth_username"] = ""
    assert client.post("/api/config", json=cfg).status_code == 200
    for key in ("auth_username", "auth_password_hash", "session_key"):
        assert main.CONFIG["app"][key] == before[key]


def test_saved_password_is_never_sent_to_another_host(client):
    main.CONFIG["unifi"].update(host="10.0.0.2", password="unifi-pw")
    main.CONFIG["sophos"].update(host="10.0.0.1", password="sophos-pw")
    r = client.post("/api/test/unifi", json={"host": "evil.example", "password": "••••••••"})
    assert r.status_code == 400
    r = client.post("/api/test/sophos-api/stream", json={"host": "evil.example", "password": "••••••••"})
    assert r.status_code == 400


# ---------------------------------------------------------------------------
# Backup / restore
# ---------------------------------------------------------------------------

def test_no_passwords_backup_leaves_out_every_secret(client):
    main.CONFIG["sophos"].update(password="pw-a", api_password="pw-b")
    main.CONFIG["unifi"]["password"] = "pw-c"
    main.CONFIG["app"]["secret"] = ""
    cfg = yaml.safe_load(zipfile.ZipFile(io.BytesIO(
        client.get("/api/backup?skip_passwords=true").content)).read("config.yaml"))
    assert "api_password" not in cfg["sophos"] and "password" not in cfg["sophos"]
    assert "password" not in cfg["unifi"]
    assert "auth_password_hash" not in cfg["app"] and "session_key" not in cfg["app"]


def test_keep_passwords_restore_keeps_every_secret(client):
    main.CONFIG["sophos"].update(password="pw-a", api_password="pw-b")
    backup = _zip_bytes(**{"config.yaml": "sophos:\n  host: x\n  password: old\n  api_password: old\n"})
    r = client.post("/api/restore?skip_passwords=true", files={"file": ("b.zip", backup, "application/zip")})
    assert r.status_code == 200
    assert (main.CONFIG["sophos"]["password"], main.CONFIG["sophos"]["api_password"]) == ("pw-a", "pw-b")


def test_restore_never_changes_the_login(client):
    """An old or foreign backup must not lock you out."""
    before = {k: main.CONFIG["app"][k] for k in ("auth_username", "auth_password_hash", "session_key")}
    foreign = yaml.dump({"app": {"auth_username": "someone", "auth_password_hash": auth.hash_password("x" * 8),
                                 "session_key": "other"}, "sophos": {"host": "y"}})
    r = client.post("/api/restore", files={"file": ("b.zip", _zip_bytes(**{"config.yaml": foreign}), "application/zip")})
    assert r.status_code == 200
    assert {k: main.CONFIG["app"][k] for k in before} == before
    assert client.get("/api/clients").status_code == 200
    # A pre-0.4 backup without any login restores fine too.
    old = _zip_bytes(**{"config.yaml": "app:\n  auth_enabled: false\nsophos:\n  host: z\n"})
    assert client.post("/api/restore", files={"file": ("b.zip", old, "application/zip")}).status_code == 200
    assert {k: main.CONFIG["app"][k] for k in before} == before


# ---------------------------------------------------------------------------
# Getting back in from the console
# ---------------------------------------------------------------------------

@pytest.fixture
def config_dir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config.yaml").write_text("sophos:\n  host: fw\napp:\n  auth_enabled: false\n")
    return tmp_path


def test_if_unset_creates_a_login_once(config_dir, capsys):
    reset_password.main(["--if-unset"])
    out = capsys.readouterr().out
    assert "password:" in out
    cfg = yaml.safe_load((config_dir / "config.yaml").read_text())
    pw = (config_dir / auth.INITIAL_PASSWORD_FILE).read_text().split("password: ")[1].strip()
    assert auth.verify_password(pw, cfg["app"]["auth_password_hash"])
    assert cfg["sophos"]["host"] == "fw"
    reset_password.main(["--if-unset"])
    assert capsys.readouterr().out == ""


def test_reset_sets_a_new_password_and_ends_sessions(config_dir, capsys):
    reset_password.main(["--if-unset"])
    before = yaml.safe_load((config_dir / "config.yaml").read_text())["app"]
    reset_password.main(["--password", "back-in-again"])
    after = yaml.safe_load((config_dir / "config.yaml").read_text())["app"]
    assert auth.verify_password("back-in-again", after["auth_password_hash"])
    assert after["session_key"] != before["session_key"]
    assert not (config_dir / auth.INITIAL_PASSWORD_FILE).exists()
    with pytest.raises(SystemExit):
        reset_password.main(["--password", "short"])
