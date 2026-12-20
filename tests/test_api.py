"""
API-level tests for behaviour documented in README.md.

Each test gets a fresh working directory and SQLite file, so nothing touches
a real config.yaml or history.db.
"""
import copy
import tempfile
import threading
import time
from pathlib import Path

import pytest

import backend.history as history

# main.py opens the history DB at import time — point it somewhere harmless first.
history.DB_PATH = Path(tempfile.mkdtemp(prefix="gwless-test-")) / "history.db"
import backend.main as main  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import backend.auth as auth  # noqa: E402

PASSWORD = "correct horse"
_BASE_CONFIG = copy.deepcopy(main.CONFIG)
_BASE_CONFIG["app"].update(auth_username="admin", auth_password_hash=auth.hash_password(PASSWORD),
                           session_key=auth.new_session_key())
CSRF = {"X-Gwless-Request": "1"}

SERVERS = [{"name": "WIFI", "vlan": 91, "gateway": "10.2.91.1", "subnet": "255.255.255.0",
            "range_start": "10.2.91.101", "range_end": "10.2.91.200"}]


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config.yaml.example").write_text("")
    if history._db is not None:
        history._db.close()
    monkeypatch.setattr(history, "_db", None)
    monkeypatch.setattr(history, "DB_PATH", tmp_path / "history.db")
    history.init_db()
    main.CONFIG.clear()
    main.CONFIG.update(copy.deepcopy(_BASE_CONFIG))
    main._login_throttle.clear()
    main._cache_leases.set([{"mac": "aa:aa:aa:aa:aa:01", "ip": "10.2.91.150", "hostname": "laptop"}])
    main._cache_sophos_cfg.set({"servers": SERVERS, "static_entries": []})
    main._cache_unifi.set({"clients": [{"mac": "aa:aa:aa:aa:aa:01", "ip": "10.2.91.150"}],
                           "ap_map": {}})
    main._cache_arp.invalidate()
    main._arp_error = None
    main._arp_failures = 0
    c = TestClient(main.app, headers=CSRF)
    assert c.post("/api/auth/login", json={"username": "admin", "password": PASSWORD}).status_code == 200
    yield c
    history._db.close()
    history._db = None


def test_renaming_a_device_keeps_dynamic_leases(client):
    """Regression: setting a name invalidated the lease cache."""
    assert client.patch("/api/device/aa:aa:aa:aa:aa:01/name", json={"name": "Office"}).status_code == 200
    [c] = client.get("/api/clients").json()["clients"]
    assert (c["custom_name"], c["source"]) == ("Office", "both")
    assert client.delete("/api/device/aa:aa:aa:aa:aa:01/name").status_code == 200
    [c] = client.get("/api/clients").json()["clients"]
    assert (c["custom_name"], c["source"]) == (None, "both")


def test_scopes_report_active_lease_count(client):
    [s] = client.get("/api/scopes").json()["scopes"]
    assert (s["leases_used"], s["leases_total"]) == (1, 100)


@pytest.mark.parametrize("body", [
    {"server_name": "WIFI", "mac": "zz", "ip": "10.2.91.23"},
    {"server_name": "WIFI", "mac": "aa:aa:aa:aa:aa:01", "ip": "nope"},
    {"server_name": "WIFI", "mac": "aa:aa:aa:aa:aa:01", "ip": "10.2.91.300"},
])
def test_reserve_rejects_malformed_input(client, body):
    assert client.post("/api/sophos/dhcp/reserve", json=body).status_code == 422


def test_unreserve_rejects_malformed_mac(client):
    assert client.post("/api/sophos/dhcp/unreserve",
                       json={"server_name": "WIFI", "mac": "bad"}).status_code == 422


def test_passwords_are_masked_and_preserved(client):
    cfg = client.get("/api/config").json()
    cfg["sophos"]["password"] = "hunter2"
    client.post("/api/config", json=cfg)
    masked = client.get("/api/config").json()
    assert masked["sophos"]["password"] == "••••••••"
    client.post("/api/config", json=masked)  # round-trip the sentinel
    assert main.CONFIG["sophos"]["password"] == "hunter2"


def test_api_secret_guards_writes_but_not_reads(client):
    main.CONFIG["app"]["secret"] = "s3cret"
    assert client.post("/api/config", json=client.get("/api/config").json()).status_code == 403
    assert client.get("/api/clients").status_code == 200
    ok = client.post("/api/config", json=client.get("/api/config").json(),
                     headers={"X-Gwless-Secret": "s3cret"})
    assert ok.status_code == 200


def test_login_flow(client):
    anon = TestClient(main.app, headers=CSRF)
    assert anon.get("/api/clients").status_code == 401
    assert anon.get("/").status_code == 200
    assert anon.post("/api/auth/login", json={"username": "admin", "password": "no"}).status_code == 401
    r = anon.post("/api/auth/login", json={"username": "admin", "password": PASSWORD})
    assert "httponly" in r.headers["set-cookie"].lower()
    assert "samesite=strict" in r.headers["set-cookie"].lower()
    assert anon.get("/api/clients").status_code == 200
    anon.post("/api/auth/logout")
    assert anon.get("/api/clients").status_code == 401


def test_backup_restore_round_trip(client):
    import io, zipfile
    cfg = client.get("/api/config").json()
    cfg["sophos"].update(host="10.0.0.1", password="hunter2")
    client.post("/api/config", json=cfg)
    full = client.get("/api/backup").content
    assert "hunter2" in zipfile.ZipFile(io.BytesIO(full)).read("config.yaml").decode()
    bare = client.get("/api/backup?skip_passwords=true").content
    assert "hunter2" not in zipfile.ZipFile(io.BytesIO(bare)).read("config.yaml").decode()
    main.CONFIG["sophos"]["host"] = "changed"
    r = client.post("/api/restore", files={"file": ("b.zip", full, "application/zip")})
    assert r.status_code == 200 and main.CONFIG["sophos"]["host"] == "10.0.0.1"
    assert client.post("/api/restore",
                       files={"file": ("x.zip", b"junk", "application/zip")}).status_code == 400


# ---------------------------------------------------------------------------
# History backup / restore (WAL-safe, validated)
# ---------------------------------------------------------------------------

def _zip(**files):
    import io, zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name.replace("_", "."), data)
    return buf.getvalue()


def _events(client):
    return len(client.get("/api/history/events").json()["events"])


def _see(client, macs):
    main._cache_leases.set([{"mac": m, "ip": f"10.0.0.{i}"} for i, m in enumerate(macs, 1)])
    main._cache_unifi.set({"clients": [], "ap_map": {}})  # only the leases above
    main._history_last_ts = 0
    client.get("/api/clients")


def _backup_db(client, tmp_path):
    import io, sqlite3, zipfile
    raw = zipfile.ZipFile(io.BytesIO(client.get("/api/backup").content)).read("history.db")
    path = tmp_path / "from-backup.db"
    path.write_bytes(raw)
    return sqlite3.connect(path)


def test_backup_includes_writes_still_in_the_wal(client, tmp_path):
    """Regression: a plain file copy of a WAL database left the tables out."""
    _see(client, ["aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02"])
    db = _backup_db(client, tmp_path)
    assert db.execute("SELECT count(*) FROM events").fetchone()[0] == _events(client)
    assert db.execute("PRAGMA journal_mode").fetchone()[0] == "delete"


def test_restore_replaces_the_live_history(client):
    """Regression: restore reported ok but the open connection kept the old data."""
    _see(client, ["aa:aa:aa:aa:aa:01"])
    backup = client.get("/api/backup").content
    snapshot = _events(client)
    _see(client, [f"bb:bb:bb:bb:bb:0{i}" for i in range(1, 6)])
    assert _events(client) > snapshot

    r = client.post("/api/restore", files={"file": ("b.zip", backup, "application/zip")})
    assert r.status_code == 200
    assert _events(client) == snapshot
    _see(client, ["cc:cc:cc:cc:cc:01"])  # and the reopened DB keeps working
    assert _events(client) == snapshot + 1


@pytest.mark.parametrize("payload, message", [
    (_zip(history_db=b"not a database"), "not a valid SQLite database"),
    (_zip(config_yaml=b"sophos: [unclosed"), "not valid YAML"),
    (_zip(config_yaml=b""), "empty or not a mapping"),
], ids=["corrupt-db", "broken-yaml", "empty-yaml"])
def test_restore_rejects_corrupt_backups_and_keeps_running(client, payload, message):
    """Regression: a corrupt history.db was accepted and broke the app."""
    _see(client, ["aa:aa:aa:aa:aa:01"])
    before = _events(client)
    r = client.post("/api/restore", files={"file": ("x.zip", payload, "application/zip")})
    assert r.status_code == 400 and message in r.json()["detail"]
    assert _events(client) == before


def test_restore_rejects_a_database_without_gwless_tables(client, tmp_path):
    import sqlite3
    other = tmp_path / "other.db"
    sqlite3.connect(other).execute("CREATE TABLE unrelated (x)").connection.commit()
    r = client.post("/api/restore", files={"file": (
        "x.zip", _zip(history_db=other.read_bytes()), "application/zip")})
    assert r.status_code == 400 and "missing tables" in r.json()["detail"]


def test_bad_database_aborts_the_whole_restore(client):
    """Nothing is applied unless every file in the backup is usable."""
    main.CONFIG["sophos"]["host"] = "current"
    payload = _zip(config_yaml=b"sophos:\n  host: from-backup\n", history_db=b"junk")
    r = client.post("/api/restore", files={"file": ("x.zip", payload, "application/zip")})
    assert r.status_code == 400
    assert main.CONFIG["sophos"]["host"] == "current"


def test_restoring_an_older_schema_is_migrated(client, tmp_path):
    """Backups from before custom names existed must still restore and work."""
    import sqlite3
    old = tmp_path / "old.db"
    db = sqlite3.connect(old)
    db.executescript("""
        CREATE TABLE devices (mac TEXT PRIMARY KEY, first_seen INTEGER NOT NULL,
            last_seen INTEGER NOT NULL, last_ip TEXT, last_hostname TEXT, vendor TEXT);
        CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
            mac TEXT NOT NULL, event TEXT NOT NULL, detail TEXT);
        INSERT INTO devices VALUES ('aa:aa:aa:aa:aa:01', 1, 1, '10.0.0.1', 'old', 'x');
    """)
    db.commit(); db.close()
    r = client.post("/api/restore", files={"file": (
        "x.zip", _zip(history_db=old.read_bytes()), "application/zip")})
    assert r.status_code == 200
    assert client.patch("/api/device/aa:aa:aa:aa:aa:01/name", json={"name": "Kept"}).status_code == 200
    [c] = client.get("/api/clients").json()["clients"]
    assert c["custom_name"] == "Kept"


def test_fixed_ip_host_from_the_arp_table(client, monkeypatch):
    main.CONFIG["sophos"]["snmp_enabled"] = True
    main._cache_arp.set([{"ip": "10.2.91.20", "mac": "00:15:5d:00:00:01",
                          "device": "Port2.91", "vlan": 91, "fresh": True}])
    monkeypatch.setattr(main.rdns, "names", lambda ips: {"10.2.91.20": "veeamrepo01"})
    clients = client.get("/api/clients?q=veeamrepo").json()["clients"]
    assert [(c["ip"], c["sophos"]["lease_type"], c["online"]) for c in clients] == \
        [("10.2.91.20", "arp", True)]


def test_requests_never_read_snmp(client, monkeypatch):
    import backend.snmp_arp as snmp_arp
    main.CONFIG["sophos"]["snmp_enabled"] = True
    monkeypatch.setattr(snmp_arp, "fetch_arp_snmp", lambda cfg: pytest.fail("SNMP in a request"))
    assert client.get("/api/clients").status_code == 200
    assert client.get("/api/stats").status_code == 200


def test_arp_failure_is_reported_and_old_table_dropped_after_three(client, monkeypatch):
    import backend.snmp_arp as snmp_arp

    def fail(cfg):
        raise RuntimeError("SNMP: No SNMP response received before timeout")

    main.CONFIG["sophos"]["snmp_enabled"] = True
    main._cache_arp.set([{"ip": "10.2.91.20", "mac": "00:15:5d:00:00:01", "fresh": True}])
    monkeypatch.setattr(snmp_arp, "fetch_arp_snmp", fail)
    main.poll_arp_once()
    body = client.get("/api/clients").json()
    assert body["arp_error"] == "SNMP: No SNMP response received before timeout"
    assert len(body["clients"]) == 2  # the last table is still shown
    main.poll_arp_once()
    main.poll_arp_once()
    assert [c["mac"] for c in client.get("/api/clients").json()["clients"]] == ["aa:aa:aa:aa:aa:01"]


def test_a_good_read_clears_the_error(client, monkeypatch):
    import backend.snmp_arp as snmp_arp
    main.CONFIG["sophos"]["snmp_enabled"] = True
    main._arp_error, main._arp_failures = "old", 2
    monkeypatch.setattr(snmp_arp, "fetch_arp_snmp", lambda cfg: [])
    main.poll_arp_once()
    assert (main._arp_error, main._arp_failures) == (None, 0)


def test_no_arp_without_snmp(client, monkeypatch):
    import backend.snmp_arp as snmp_arp
    monkeypatch.setattr(snmp_arp, "fetch_arp_snmp", lambda cfg: pytest.fail("SNMP used"))
    main._arp_error = "old"
    main.poll_arp_once()
    assert client.get("/api/clients").json()["arp_error"] is None


def test_snmp_passwords_are_masked_and_kept(client, monkeypatch):
    main.CONFIG["sophos"].update(snmp_enabled=True, snmp_username="gwless",
                                 snmp_auth_password="auth-secret-123", snmp_priv_password="priv-secret-123")
    monkeypatch.setattr(main, "_save_config", lambda cfg: None)
    cfg = client.get("/api/config").json()
    assert cfg["sophos"]["snmp_auth_password"] == main.MASKED_SENTINEL
    assert cfg["sophos"]["snmp_priv_password"] == main.MASKED_SENTINEL
    del cfg["locked"]
    assert client.post("/api/config", json=cfg).status_code == 200
    assert main.CONFIG["sophos"]["snmp_auth_password"] == "auth-secret-123"
    assert main.CONFIG["sophos"]["snmp_priv_password"] == "priv-secret-123"


def test_unknown_snmp_algorithm_is_refused(client, monkeypatch):
    monkeypatch.setattr(main, "_save_config", lambda cfg: None)
    cfg = client.get("/api/config").json()
    del cfg["locked"]
    cfg["sophos"]["snmp_auth_protocol"] = "SHA1"
    assert client.post("/api/config", json=cfg).status_code == 422


def test_old_ssh_settings_are_dropped_at_save(client, monkeypatch):
    main.CONFIG["sophos"].update(ssh_enabled=True, ssh_port=22, ssh_host_key="ab12",
                                 poll_interval_leases=60)
    monkeypatch.setattr(main, "_save_config", lambda cfg: None)
    cfg = client.get("/api/config").json()
    del cfg["locked"]
    assert client.post("/api/config", json=cfg).status_code == 200
    assert not {"ssh_enabled", "ssh_port", "ssh_host_key", "poll_interval_leases"} & set(main.CONFIG["sophos"])


def test_there_is_no_ssh_test(client):
    assert client.post("/api/test/sophos-ssh/stream", json={}).status_code in (404, 405)


@pytest.mark.parametrize("port", [0, 65536])
def test_snmp_port_out_of_range_is_refused(client, monkeypatch, port):
    monkeypatch.setattr(main, "_save_config", lambda cfg: None)
    cfg = client.get("/api/config").json()
    del cfg["locked"]
    cfg["sophos"]["snmp_port"] = port
    assert client.post("/api/config", json=cfg).status_code == 422


def test_snmp_passwords_come_from_the_environment(monkeypatch):
    import backend.env_config as env_config
    monkeypatch.setenv("GWLESS_SOPHOS_SNMP_AUTH_PASSWORD", "from-ansible-123")
    cfg = env_config.apply({"sophos": {"snmp_auth_password": "old"}})
    assert cfg["sophos"]["snmp_auth_password"] == "from-ansible-123"
    assert "snmp_auth_password" not in env_config.for_disk(cfg)["sophos"]
    assert "sophos.snmp_auth_password" in env_config.locked_names()


def test_clients_say_whether_leases_can_come_in(client):
    main.CONFIG["syslog"]["enabled"] = False
    assert client.get("/api/clients").json()["syslog_enabled"] is False
    main.CONFIG["syslog"]["enabled"] = True
    assert client.get("/api/clients").json()["syslog_enabled"] is True


# ---------------------------------------------------------------------------
# UniFi and the Sophos XML API are read by the poll thread, never by a page
# ---------------------------------------------------------------------------

def test_pages_never_wait_for_unifi_or_sophos(client, monkeypatch):
    import backend.sophos as sophos
    import backend.unifi as unifi
    monkeypatch.setattr(sophos, "fetch_dhcp_server_config", lambda cfg: pytest.fail("XML API in a request"))
    monkeypatch.setattr(unifi, "UniFiClient", lambda cfg: pytest.fail("UniFi in a request"))
    main.CONFIG["sophos"]["host"] = main.CONFIG["unifi"]["host"] = "10.0.0.1"
    for cache in (main._cache_unifi, main._cache_sophos_cfg):
        cache.get().timestamp -= 10_000  # long overdue
    body = client.get("/api/clients").json()
    assert [c["mac"] for c in body["clients"]] == ["aa:aa:aa:aa:aa:01"]
    assert body["unifi_stale"] is True
    for path in ("/api/stats", "/api/scopes", "/api/clients/aa:aa:aa:aa:aa:01"):
        assert client.get(path).status_code == 200


def test_poll_reads_unifi_and_keeps_old_data_on_failure(client, monkeypatch):
    import backend.unifi as unifi

    class Fake:
        fail = False

        def __init__(self, cfg):
            assert cfg["host"] == "https://10.0.0.2:443"

        def fetch_clients(self):
            if Fake.fail:
                raise RuntimeError("controller down")
            return [{"mac": "bb:bb:bb:bb:bb:01", "ip": "10.2.91.9"}]

        def fetch_ap_map(self):
            return {}

    monkeypatch.setattr(unifi, "UniFiClient", Fake)
    monkeypatch.setattr(main, "_unifi_client", None)
    main.CONFIG["unifi"]["host"] = "10.0.0.2"
    main.refresh_unifi()
    assert main._get_unifi_data()["clients"][0]["mac"] == "bb:bb:bb:bb:bb:01"
    assert main._unifi_error is None and not main._cache_unifi.is_stale
    Fake.fail = True
    main.refresh_unifi()
    assert main._get_unifi_data()["clients"][0]["mac"] == "bb:bb:bb:bb:bb:01"
    assert main._unifi_error == "controller down" and main._cache_unifi.is_stale


def test_poll_reads_the_xml_api(client, monkeypatch):
    import backend.sophos as sophos
    monkeypatch.setattr(sophos, "fetch_dhcp_server_config",
                        lambda cfg: {"servers": SERVERS, "static_entries": [{"mac": "cc:cc:cc:cc:cc:01"}]})
    main.CONFIG["sophos"]["host"] = "10.0.0.1"
    main.refresh_sophos_config()
    assert main._get_sophos_config()["static_entries"] == [{"mac": "cc:cc:cc:cc:cc:01"}]


def test_no_host_means_no_data(client):
    main.CONFIG["unifi"]["host"] = ""
    main.refresh_unifi()
    assert main._get_unifi_data() == {"clients": [], "ap_map": {}}


@pytest.fixture
def poll_thread(monkeypatch):
    """The real poll loop in a thread, with fake sources, stopped afterwards."""
    import threading
    calls = []
    gate = threading.Event()
    gate.set()

    def fake_unifi():
        gate.wait(5)
        calls.append(("unifi", main.CONFIG["unifi"].get("site")))
        main._cache_unifi.set({"clients": [], "ap_map": {}})

    monkeypatch.setattr(main, "refresh_unifi", fake_unifi)
    monkeypatch.setattr(main, "refresh_sophos_config", lambda: calls.append(("sophos", None)))
    stop = threading.Event()
    t = threading.Thread(target=main._poll_loop, args=(stop,), daemon=True)
    monkeypatch.setattr(main, "_poll_thread", t)
    with main._poll_cond:
        main._polled_since_reset = False
    t.start()
    yield calls, gate
    stop.set()
    main._poll_wakeup.set()
    t.join(5)
    assert not t.is_alive()


def test_first_load_waits_for_the_first_round(client, poll_thread):
    calls, _ = poll_thread
    assert client.get("/api/clients").status_code == 200
    assert ("unifi", "default") in calls and main._polled_since_reset


def test_a_round_started_before_a_save_does_not_count(client, poll_thread):
    import threading
    import time
    calls, gate = poll_thread
    client.get("/api/clients")  # first round done
    gate.clear()                # the next round hangs in UniFi...
    main._poll_wakeup.set()
    time.sleep(0.2)
    main.CONFIG["unifi"]["site"] = "new-site"
    main._rebuild_caches()      # ...while the settings are saved
    assert not main._polled_since_reset
    done = []
    t = threading.Thread(target=lambda: done.append(client.get("/api/clients").status_code))
    t.start()
    time.sleep(0.3)
    assert not done             # the page waits for a round with the new settings
    gate.set()
    t.join(5)
    assert done == [200] and calls[-2:] == [("unifi", "new-site"), ("sophos", None)]


def test_refresh_answers_after_a_round(client, poll_thread):
    calls, _ = poll_thread
    client.get("/api/clients")
    n = len(calls)
    assert client.get("/api/refresh").json() == {"status": "refreshed"}
    assert len(calls) >= n + 2


def test_a_save_mid_round_drops_the_old_unifi_login(client, monkeypatch):
    """refresh_unifi made with the old settings must not keep its client."""
    import backend.unifi as unifi
    made = []

    class Fake:
        def __init__(self, cfg):
            made.append(cfg["site"])
            if len(made) == 1:
                main.CONFIG["unifi"]["site"] = "new-site"
                main._rebuild_caches()  # saved while this login runs

        def fetch_clients(self):
            return [{"mac": "bb:bb:bb:bb:bb:02"}]

        def fetch_ap_map(self):
            return {}

    monkeypatch.setattr(unifi, "UniFiClient", Fake)
    monkeypatch.setattr(main, "_unifi_client", None)
    main.CONFIG["unifi"].update(host="10.0.0.2", site="old-site")
    main.refresh_unifi()
    assert main._unifi_client is None and main._get_unifi_data() == {"clients": [], "ap_map": {}}
    main.refresh_unifi()
    assert made == ["old-site", "new-site"]
    assert main._unifi_client is not None and main._get_unifi_data()["clients"]


def test_save_then_refresh_needs_one_round(client, poll_thread):
    """The page saves, then calls /api/refresh: the table must then show
    at once, not wait for another round."""
    import threading
    import time
    calls, gate = poll_thread
    client.get("/api/clients")
    gate.clear()                # the round the save starts hangs in UniFi
    main._rebuild_caches()
    time.sleep(0.2)
    done = []
    t = threading.Thread(target=lambda: done.append(client.get("/api/refresh").status_code))
    t.start()
    time.sleep(0.2)
    gate.set()
    t.join(10)
    assert done == [200]
    assert main._polled_since_reset  # the next /api/clients does not wait


def test_refresh_waits_for_a_round_started_after_it(client, poll_thread, monkeypatch):
    import threading
    import time
    calls, gate = poll_thread
    client.get("/api/clients")
    starts = []
    inner = main.refresh_unifi

    def timed():
        starts.append(time.monotonic())
        inner()

    monkeypatch.setattr(main, "refresh_unifi", timed)
    gate.clear()
    main._poll_wakeup.set()     # a round starts and hangs in UniFi
    time.sleep(0.2)
    called_at = time.monotonic()
    done = []
    t = threading.Thread(target=lambda: done.append(client.get("/api/refresh").status_code))
    t.start()
    time.sleep(0.2)
    gate.set()
    t.join(10)
    # Not just the round that was already running: one that began after the call.
    assert done == [200] and any(s > called_at for s in starts)


def test_proxmox_guest_name_fills_a_missing_hostname(client):
    main._cache_arp.set([{"ip": "10.250.50.64", "mac": "bc:24:11:5a:e8:3a", "fresh": True}])
    main.CONFIG["sophos"]["snmp_enabled"] = True
    main._cache_proxmox.set({
        "bc:24:11:5a:e8:3a": {"name": "dynadash", "vmid": 210, "node": "pve", "type": "lxc"},
        "aa:aa:aa:aa:aa:01": {"name": "not-used", "vmid": 1, "node": "pve", "type": "qemu"},
    })
    by_mac = {c["mac"]: c for c in client.get("/api/clients").json()["clients"]}
    assert by_mac["bc:24:11:5a:e8:3a"]["hostname"] == "dynadash"
    assert by_mac["bc:24:11:5a:e8:3a"]["proxmox"]["vmid"] == 210
    assert by_mac["aa:aa:aa:aa:aa:01"]["hostname"] == "laptop"  # DHCP's name wins
    assert client.get("/api/clients?q=dynadash").json()["total"] == 1


def test_proxmox_token_secret_is_masked_and_kept(client, monkeypatch):
    main.CONFIG["proxmox"].update(host="10.250.50.10", token_id="gwless@pve!gwless", token_secret="tok-123")
    monkeypatch.setattr(main, "_save_config", lambda cfg: None)
    cfg = client.get("/api/config").json()
    assert cfg["proxmox"]["token_secret"] == main.MASKED_SENTINEL
    del cfg["locked"]
    assert client.post("/api/config", json=cfg).status_code == 200
    assert main.CONFIG["proxmox"]["token_secret"] == "tok-123"


def test_poll_reads_proxmox_and_keeps_old_names_on_failure(client, monkeypatch):
    import backend.proxmox as proxmox
    names = {"bc:24:11:00:00:01": {"name": "pbs", "vmid": 5, "node": "pve", "type": "qemu"}}
    monkeypatch.setattr(proxmox, "fetch_guest_names", lambda cfg: names)
    main.CONFIG["proxmox"]["host"] = "10.250.50.10"
    main.refresh_proxmox()
    assert main._get_proxmox_names() == names and main._proxmox_error is None

    def fail(cfg):
        raise RuntimeError("401")
    monkeypatch.setattr(proxmox, "fetch_guest_names", fail)
    main.refresh_proxmox()
    assert main._get_proxmox_names() == names and main._proxmox_error == "401"


def test_proxmox_name_wins_over_ptr_and_skips_the_lookup(client, monkeypatch):
    main.CONFIG["sophos"]["snmp_enabled"] = True
    main._cache_arp.set([{"ip": "10.250.50.64", "mac": "BC:24:11:5A:E8:3A", "fresh": True},
                         {"ip": "10.250.50.93", "mac": "00:15:5d:32:12:03", "fresh": True}])
    main._cache_proxmox.set({"bc:24:11:5a:e8:3a": {"name": "dynadash", "vmid": 210, "node": "pve", "type": "lxc"}})
    asked = []
    monkeypatch.setattr(main.rdns, "names", lambda ips: asked.extend(ips) or {"10.250.50.93": "veeamrepo01"})
    names = {c["ip"]: c["hostname"] for c in client.get("/api/clients").json()["clients"]}
    assert names["10.250.50.64"] == "dynadash" and names["10.250.50.93"] == "veeamrepo01"
    assert asked == ["10.250.50.93"]


def test_a_proxmox_read_overtaken_by_a_save_is_thrown_away(client, monkeypatch):
    import backend.proxmox as proxmox
    main.CONFIG["proxmox"]["host"] = "10.250.50.10"

    def slow_read(cfg):
        main._rebuild_caches()  # settings saved while the read runs
        return {"bc:24:11:00:00:01": {"name": "old", "vmid": 1, "node": "pve", "type": "lxc"}}

    monkeypatch.setattr(proxmox, "fetch_guest_names", slow_read)
    main.refresh_proxmox()
    assert main._get_proxmox_names() == {}


def test_proxmox_is_not_read_in_the_poll_round(client, poll_thread, monkeypatch):
    calls, _ = poll_thread
    monkeypatch.setattr(main, "refresh_proxmox", lambda: calls.append(("proxmox", None)))
    assert client.get("/api/refresh").status_code == 200
    assert ("proxmox", None) not in calls


def test_the_proxmox_thread_reads_again_when_woken(monkeypatch):
    reads = []
    monkeypatch.setattr(main, "refresh_proxmox", lambda: reads.append(1))
    stop = threading.Event()
    t = threading.Thread(target=main._proxmox_loop, args=(stop,), daemon=True)
    t.start()
    deadline = time.monotonic() + 5
    while not reads and time.monotonic() < deadline:
        time.sleep(0.01)
    main._rebuild_caches()  # a settings save wakes it
    while len(reads) < 2 and time.monotonic() < deadline:
        time.sleep(0.01)
    stop.set()
    main._proxmox_wakeup.set()
    t.join(5)
    assert len(reads) >= 2 and not t.is_alive()


def test_proxmox_test_never_sends_the_saved_secret_to_another_host(client):
    main.CONFIG["proxmox"].update(host="10.250.50.10", token_id="gwless@pve!gwless", token_secret="tok-123")
    r = client.post("/api/test/proxmox/stream", json={
        "host": "evil.example", "token_id": "gwless@pve!gwless", "token_secret": main.MASKED_SENTINEL})
    assert r.status_code == 400


def test_proxmox_token_comes_from_the_environment(monkeypatch):
    import backend.env_config as env_config
    monkeypatch.setenv("GWLESS_PROXMOX_TOKEN_SECRET", "from-ansible")
    cfg = env_config.apply({"proxmox": {"token_secret": "old"}})
    assert cfg["proxmox"]["token_secret"] == "from-ansible"
    assert "token_secret" not in env_config.for_disk(cfg).get("proxmox", {})
    assert "proxmox.token_secret" in env_config.locked_names()
