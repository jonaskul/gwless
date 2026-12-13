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
