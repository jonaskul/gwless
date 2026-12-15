"""Installed and updated from outside (the Ansible role): GWLESS_MANAGED and
GWLESS_DATA_DIR."""
import importlib
import os
import subprocess
import sys
from pathlib import Path

import pytest

import backend.paths as paths
from tests.test_api import client, main  # noqa: F401  (the fixture)


def test_in_app_updates_are_off_when_managed(client, monkeypatch):
    monkeypatch.setattr(paths, "MANAGED", "ansible")
    assert client.get("/api/update/info").json()["managed"] == "ansible"
    for url in ("/api/update/apply", "/api/update/os"):
        r = client.post(url)
        assert r.status_code == 409, url
        assert "ansible" in r.json()["detail"]


def test_in_app_updates_stay_on_otherwise(client, monkeypatch):
    monkeypatch.setattr(paths, "MANAGED", "")
    assert client.get("/api/update/info").json()["managed"] is None
    assert main._refuse_when_managed() is None


def test_data_dir_holds_every_data_file(tmp_path, monkeypatch):
    monkeypatch.setenv("GWLESS_DATA_DIR", str(tmp_path))
    try:
        importlib.reload(paths)
        assert paths.data_file("config.yaml") == tmp_path / "config.yaml"
    finally:
        monkeypatch.delenv("GWLESS_DATA_DIR")
        importlib.reload(paths)
    assert paths.DATA_DIR is None
    assert paths.data_file("oui.json") == Path("/opt/gwless/oui.json")


def test_reset_password_uses_the_data_dir(tmp_path):
    """In a fresh process, as reset-password.sh runs it."""
    (tmp_path / "config.yaml").write_text("app: {}\n")
    env = {**os.environ, "GWLESS_DATA_DIR": str(tmp_path)}
    root = Path(__file__).resolve().parent.parent
    out = subprocess.run([sys.executable, "-m", "backend.reset_password", "--if-unset"],
                         cwd=root, env=env, capture_output=True, text=True, check=True).stdout
    assert "password:" in out
    assert (tmp_path / "initial-admin-password").exists()
    assert "auth_password_hash" in (tmp_path / "config.yaml").read_text()


ENV = {
    "GWLESS_SOPHOS_HOST": "10.0.0.1",
    "GWLESS_SOPHOS_PASSWORD": "sophos-secret",
    "GWLESS_UNIFI_PASSWORD": "unifi-secret",
}


def test_settings_from_the_environment_win_and_are_not_saved(client, monkeypatch, tmp_path):
    import backend.env_config as env_config
    for k, v in ENV.items():
        monkeypatch.setenv(k, v)
    env_config.apply(main.CONFIG)
    (tmp_path / "config.yaml").write_text("")

    cfg = client.get("/api/config").json()
    assert cfg["locked"] == ["sophos.host", "sophos.password", "unifi.password"]
    assert cfg["sophos"]["host"] == "10.0.0.1"
    assert cfg["sophos"]["password"] != "sophos-secret"  # masked as always

    # The page sends other values: the environment's stay, and none is written.
    cfg["sophos"]["host"] = "evil.example"
    cfg["sophos"]["password"] = "typed-on-the-page"
    cfg.pop("locked")
    assert client.post("/api/config", json=cfg).status_code == 200
    assert main.CONFIG["sophos"]["host"] == "10.0.0.1"
    assert main.CONFIG["sophos"]["password"] == "sophos-secret"
    on_disk = (tmp_path / "config.yaml").read_text()
    for secret in ("10.0.0.1", "sophos-secret", "unifi-secret", "evil.example", "typed-on-the-page"):
        assert secret not in on_disk

    backup = client.get("/api/backup").content
    import io, zipfile
    zipped = zipfile.ZipFile(io.BytesIO(backup)).read("config.yaml").decode()
    assert "sophos-secret" not in zipped and "unifi-secret" not in zipped


def test_login_password_from_the_environment(client, monkeypatch, tmp_path):
    import backend.auth as auth
    monkeypatch.setenv("GWLESS_PASSWORD", "from-github-secret")
    (tmp_path / "config.yaml").write_text("")
    monkeypatch.setattr(main, "_config_path", lambda: tmp_path / "config.yaml")
    old_key = main.CONFIG["app"]["session_key"]
    main._ensure_login()
    assert auth.verify_password("from-github-secret", main.CONFIG["app"]["auth_password_hash"])
    assert main.CONFIG["app"]["session_key"] != old_key  # old sessions end
    assert client.get("/api/config").status_code == 401
    assert client.post("/api/auth/login", json={"username": "admin", "password": "from-github-secret"}).status_code == 200

    cfg = client.get("/api/config").json()
    assert "app.auth_password" in cfg["locked"]
    cfg.pop("locked")
    cfg["app"]["auth_password"] = "another-password"
    assert client.post("/api/config", json=cfg).status_code == 409


def test_reset_password_refuses_when_set_in_code(tmp_path):
    (tmp_path / "config.yaml").write_text("app: {}\n")
    env = {**os.environ, "GWLESS_DATA_DIR": str(tmp_path), "GWLESS_PASSWORD": "x" * 12}
    root = Path(__file__).resolve().parent.parent
    r = subprocess.run([sys.executable, "-m", "backend.reset_password"], cwd=root, env=env,
                       capture_output=True, text=True)
    assert r.returncode != 0 and "GWLESS_PASSWORD" in r.stderr


def test_sophos_password_from_the_environment_empties_api_password(monkeypatch):
    import backend.env_config as env_config
    monkeypatch.setenv("GWLESS_SOPHOS_PASSWORD", "sophos-secret")
    cfg = {"sophos": {"password": "old", "api_password": "old-api"}}
    env_config.apply(cfg)
    assert cfg["sophos"] == {"password": "sophos-secret", "api_password": ""}
    assert "api_password" not in env_config.for_disk(cfg)["sophos"]

    monkeypatch.delenv("GWLESS_SOPHOS_PASSWORD")
    cfg = {"sophos": {"password": "old", "api_password": "old-api"}}
    assert env_config.apply(cfg)["sophos"]["api_password"] == "old-api"


def test_short_login_password_from_the_environment_is_refused(monkeypatch):
    monkeypatch.setenv("GWLESS_PASSWORD", "short")
    with pytest.raises(SystemExit, match="GWLESS_PASSWORD"):
        main._ensure_login()


def test_reset_password_script_reads_the_env_file_as_text(tmp_path):
    """reset-password.sh must not run /etc/gwless/env as shell code."""
    root = Path(__file__).resolve().parent.parent
    script = (root / "reset-password.sh").read_text()
    start = script.index("    while IFS= read -r line")
    loop = script[start:script.index("done < /etc/gwless/env") + len("done")]
    marker = tmp_path / "ran"
    env_file = tmp_path / "env"
    env_file.write_text(f"GWLESS_DATA_DIR=/x y\nGWLESS_PASSWORD=a$(touch {marker})`touch {marker}` b\nOTHER=1\n")
    out = subprocess.run(
        ["bash", "-c", f'set -euo pipefail\n{loop} < "$1"\nprintf "%s|%s|%s" "$GWLESS_DATA_DIR" "$GWLESS_PASSWORD" "${{OTHER:-}}"',
         "_", str(env_file)], capture_output=True, text=True, check=True).stdout
    assert out == f"/x y|a$(touch {marker})`touch {marker}` b|"
    assert not marker.exists()
