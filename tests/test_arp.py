"""Tests for reading the firewall's ARP table over SNMPv3."""
import ipaddress
import os
import shutil
import socket
import subprocess
import time

import pytest

import backend.snmp_arp as snmp_arp
from backend.snmp_arp import (
    parse_if_names, parse_ip_net_to_media, parse_ip_net_to_physical,
)

MAC_REPO = bytes.fromhex("00155d320a01")
MAC_PHONE = bytes.fromhex("fc3cd70777bb")
MAC_ROUTER = bytes.fromhex("aabbcc001122")
MAC_WAN = bytes.fromhex("001122334455")

IF_NAMES = {3: "Port1", 7: "Port2.50", 8: "Port2.91", 9: "Port8"}


def _phys(if_index, ip, mac, state, type_=3, with_length=True):
    """The columns net-snmp serves for one ipNetToPhysicalTable row."""
    addr = tuple(int(o) for o in ip.split("."))
    index = (if_index, 1) + ((4,) if with_length else ()) + addr
    return [((4,) + index, mac), ((6,) + index, type_), ((7,) + index, state), ((8,) + index, 1)]


PHYSICAL = (
    _phys(7, "10.250.50.93", MAC_REPO, 1)              # reachable
    + _phys(8, "10.2.91.133", MAC_PHONE, 2)            # stale
    + _phys(3, "192.168.1.10", MAC_ROUTER, 3)          # delay
    + _phys(9, "84.208.20.1", MAC_WAN, 1)              # public: the WAN side
    + _phys(7, "10.250.50.20", b"", 7)                 # incomplete
    + _phys(7, "10.250.50.21", MAC_PHONE, 1, type_=2)  # invalid
    # an IPv6 neighbour (address type 2, 16 octets)
    + [((4, 7, 2, 16) + (0xfe, 0x80) + (0,) * 14, MAC_REPO), ((7, 7, 2, 16) + (0xfe, 0x80) + (0,) * 14, 1)]
)


def test_keeps_complete_private_entries():
    assert [e["ip"] for e in parse_ip_net_to_physical(PHYSICAL, IF_NAMES)] == \
        ["10.2.91.133", "10.250.50.93", "192.168.1.10"]


def test_mac_vlan_and_state():
    [repo] = [e for e in parse_ip_net_to_physical(PHYSICAL, IF_NAMES) if e["ip"] == "10.250.50.93"]
    assert repo == {"ip": "10.250.50.93", "mac": "00:15:5d:32:0a:01",
                    "device": "Port2.50", "vlan": 50, "fresh": True}


def test_only_recent_neighbours_are_fresh():
    fresh = {e["ip"]: e["fresh"] for e in parse_ip_net_to_physical(PHYSICAL, IF_NAMES)}
    assert fresh == {"10.250.50.93": True, "10.2.91.133": False, "192.168.1.10": True}


def test_untagged_or_unknown_interface_has_no_vlan():
    entries = parse_ip_net_to_physical(_phys(3, "192.168.1.10", MAC_ROUTER, 1)
                                       + _phys(42, "192.168.1.11", MAC_REPO, 1), IF_NAMES)
    assert [(e["device"], e["vlan"]) for e in entries] == [("Port1", None), ("", None)]


def test_index_without_the_address_length_is_read_too():
    [e] = parse_ip_net_to_physical(_phys(7, "10.250.50.93", MAC_REPO, 1, with_length=False), IF_NAMES)
    assert e["ip"] == "10.250.50.93"


def test_no_state_means_unknown_freshness():
    rows = [r for r in _phys(7, "10.250.50.93", MAC_REPO, 1) if r[0][0] != 7]
    assert [e["fresh"] for e in parse_ip_net_to_physical(rows, IF_NAMES)] == [None]


def test_the_older_table_has_no_state():
    rows = [
        ((1, 7, 10, 250, 50, 93), 7), ((2, 7, 10, 250, 50, 93), MAC_REPO),
        ((3, 7, 10, 250, 50, 93), bytes([10, 250, 50, 93])), ((4, 7, 10, 250, 50, 93), 3),
        ((2, 9, 84, 208, 20, 1), MAC_WAN), ((4, 9, 84, 208, 20, 1), 3),
        ((2, 7, 10, 250, 50, 20), MAC_PHONE), ((4, 7, 10, 250, 50, 20), 2),  # invalid
    ]
    assert parse_ip_net_to_media(rows, IF_NAMES) == [
        {"ip": "10.250.50.93", "mac": "00:15:5d:32:0a:01", "device": "Port2.50", "vlan": 50, "fresh": None}]


def test_interface_names():
    assert parse_if_names([((7,), b"Port2.50"), ((3,), b"Port1"), ((1, 2), b"x"), ((4,), 5)]) == \
        {7: "Port2.50", 3: "Port1"}


def test_garbage_gives_nothing():
    assert parse_ip_net_to_physical([], {}) == []
    assert parse_ip_net_to_physical([((4, 1), MAC_REPO), ((4, 7, 1, 4, 10, 0, 0), MAC_REPO)], {}) == []


@pytest.mark.parametrize("change,message", [
    ({"snmp_username": ""}, "username"),
    ({"snmp_auth_password": "short"}, "authentication password"),
    ({"snmp_priv_password": ""}, "encryption password"),
    ({"snmp_auth_protocol": "SHA1"}, "authentication algorithm"),
    ({"host": ""}, "host"),
])
def test_settings_are_checked_before_anything_is_sent(change, message):
    cfg = {"host": "10.250.50.1", "snmp_username": "gwless",
           "snmp_auth_password": "a" * 12, "snmp_priv_password": "p" * 12, **change}
    with pytest.raises(ValueError, match=message):
        snmp_arp.fetch_arp_snmp(cfg)


def test_without_encryption_no_encryption_password_is_needed(monkeypatch):
    cfg = {"snmp_username": "gwless", "snmp_auth_password": "a" * 12,
           "snmp_priv_protocol": "none", "snmp_priv_password": ""}
    snmp_arp._user(cfg)  # does not raise


# ---------------------------------------------------------------------------
# Against a real net-snmp agent (the agent SFOS runs), when snmpd is installed
# ---------------------------------------------------------------------------

AUTH, PRIV = "auth-pass-1234", "priv-pass-1234"


@pytest.fixture(scope="module")
def snmpd(tmp_path_factory):
    binary = shutil.which("snmpd") or ("/usr/sbin/snmpd" if os.path.exists("/usr/sbin/snmpd") else None)
    if not binary:
        if os.environ.get("GWLESS_REQUIRE_SNMPD"):
            pytest.fail("snmpd is not installed")
        pytest.skip("snmpd is not installed")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    d = tmp_path_factory.mktemp("snmpd")
    conf = d / "snmpd.conf"
    conf.write_text(f"agentAddress udp:127.0.0.1:{port}\n"
                    f"createUser gwless SHA-256 {AUTH} AES {PRIV}\n"
                    "rouser gwless priv\n")
    proc = subprocess.Popen([binary, "-f", "-C", "-c", str(conf), "-Lf", str(d / "log"),
                             "-p", str(d / "pid"), "-r", "--persistentDir=" + str(d)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
    if proc.poll() is not None:
        pytest.fail("snmpd did not start")
    yield {"host": "127.0.0.1", "snmp_port": port, "snmp_username": "gwless",
           "snmp_auth_protocol": "SHA256", "snmp_auth_password": AUTH,
           "snmp_priv_protocol": "AES", "snmp_priv_password": PRIV}
    proc.terminate()
    proc.wait(5)


def test_reads_a_real_agent(snmpd, monkeypatch):
    # The machine's own neighbours (its gateway at least, which the test run
    # has just talked to) need not be private, so any address counts here.
    monkeypatch.setattr(snmp_arp, "_RFC1918", (ipaddress.IPv4Network("0.0.0.0/0"),))
    entries = snmp_arp.fetch_arp_snmp(snmpd)
    assert entries, "the agent gave no neighbours"
    for e in entries:
        assert set(e) == {"ip", "mac", "device", "vlan", "fresh"}
        assert len(e["mac"]) == 17 and e["device"]


def test_wrong_password_says_so(snmpd):
    with pytest.raises(RuntimeError, match="wrong authentication password"):
        snmp_arp.fetch_arp_snmp({**snmpd, "snmp_auth_password": "not-the-password"})


def test_unknown_user_says_so(snmpd):
    with pytest.raises(RuntimeError, match="no SNMPv3 user"):
        snmp_arp.fetch_arp_snmp({**snmpd, "snmp_username": "nobody"})


def test_diagnose_reports_success(snmpd):
    events = []
    snmp_arp.diagnose_snmp(snmpd, lambda msg, level="info", **kw: events.append((msg, kw)))
    assert events[-1][1] == {"final": True, "ok": True}


@pytest.mark.parametrize("change,warning", [
    ({"snmp_auth_protocol": "MD5"}, "MD5"),
    ({"snmp_priv_protocol": "DES"}, "DES"),
    ({"snmp_priv_protocol": "none"}, "clear text"),
])
def test_diagnose_warns_about_weak_settings(change, warning):
    events = []
    snmp_arp.diagnose_snmp({"host": "", **change}, lambda msg, level="info", **kw: events.append((msg, level)))
    assert any(level == "warn" and warning in msg for msg, level in events)
