"""Tests for reading the firewall's ARP table over SSH."""
import pytest

import backend.sophos as sophos
from backend.sophos import fetch_arp_ssh, parse_arp

PROC = """IP address       HW type     Flags       HW address            Mask     Device
10.250.50.93     0x1         0x2         00:15:5D:32:0A:01     *        Port2.50
10.250.50.20     0x1         0x0         00:00:00:00:00:00     *        Port2.50
10.2.91.133      0x1         0x2         fc:3c:d7:07:77:bb     *        Port2.91
192.168.1.10     0x1         0x6         aa:bb:cc:00:11:22     *        Port1
84.208.20.1      0x1         0x2         00:11:22:33:44:55     *        Port8
10.250.50.93     0x1         0x2         00:15:5d:32:0a:01     *        Port2.50
"""
NEIGH = """10.250.50.93 dev Port2.50 lladdr 00:15:5d:32:0a:01 REACHABLE
10.2.91.133 dev Port2.91 lladdr fc:3c:d7:07:77:bb STALE
192.168.1.10 dev Port1 lladdr aa:bb:cc:00:11:22 router DELAY
10.250.50.20 dev Port2.50 FAILED
"""


def test_keeps_complete_private_entries():
    assert [e["ip"] for e in parse_arp(PROC)] == ["10.250.50.93", "10.2.91.133", "192.168.1.10"]


def test_mac_is_lowercase_and_vlan_comes_from_the_interface():
    assert parse_arp(PROC, NEIGH)[0] == {"ip": "10.250.50.93", "mac": "00:15:5d:32:0a:01",
                                         "device": "Port2.50", "vlan": 50, "fresh": True}


def test_untagged_interface_has_no_vlan():
    [entry] = [e for e in parse_arp(PROC) if e["ip"] == "192.168.1.10"]
    assert entry["vlan"] is None


def test_only_recent_neighbours_are_fresh():
    fresh = {e["ip"]: e["fresh"] for e in parse_arp(PROC, NEIGH)}
    assert fresh == {"10.250.50.93": True, "10.2.91.133": False, "192.168.1.10": True}


def test_without_ip_neigh_freshness_is_unknown():
    assert {e["fresh"] for e in parse_arp(PROC, "sh: ip: not found")} == {None}


def test_garbage_gives_nothing():
    assert parse_arp("") == []


# ---------------------------------------------------------------------------
# The SSH menu walk, with a fake paramiko and a fake clock
# ---------------------------------------------------------------------------

class FakeClock:
    def __init__(self):
        self.now = 0.0

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class FakeChannel:
    """Answers like the SFOS console: menu, Device Management menu, shell."""

    def __init__(self, shell=True, answer=None):
        self.out = ["Main Menu\nSelect Menu Number: "]
        self.shell = shell
        self.answer = answer
        self.sent = []

    def recv_ready(self):
        return bool(self.out)

    def recv(self, _n):
        return self.out.pop(0).encode()

    def send(self, data):
        self.sent.append(data)
        if data == "5\n":
            self.out.append("Device Management\nSelect Menu Number: ")
        elif data == "3\n" and self.shell:
            self.out.append("XGS107_SFOS 22.0.0 GA# ")
        elif self.shell and data.endswith('echo __GWLESS_""END__\n'):
            self.out.append(data)  # the terminal echoes the command
            self.out.append(self.answer if self.answer is not None else
                            NEIGH + "__GWLESS_ARP__\n" + PROC + "__GWLESS_END__\nXGS107_SFOS 22.0.0 GA# ")

    def close(self):
        pass


class FakeSSHClient:
    channel = None

    def set_missing_host_key_policy(self, _policy):
        pass

    def connect(self, *args, **kwargs):
        pass

    def invoke_shell(self, **kwargs):
        return FakeSSHClient.channel

    def close(self):
        pass


CONFIG = {"host": "10.250.50.1", "username": "admin", "password": "pw", "ssh_host_key": "ab"}


@pytest.fixture
def fake_ssh(monkeypatch):
    clock = FakeClock()
    monkeypatch.setattr(sophos, "time", clock)
    monkeypatch.setattr(sophos.paramiko, "SSHClient", FakeSSHClient)
    return clock


def test_reads_the_table_through_the_menu(fake_ssh):
    FakeSSHClient.channel = FakeChannel()
    entries = fetch_arp_ssh(CONFIG)
    assert [(e["ip"], e["fresh"]) for e in entries] == \
        [("10.250.50.93", True), ("10.2.91.133", False), ("192.168.1.10", True)]
    assert FakeSSHClient.channel.sent[:2] == ["5\n", "3\n"]


def test_no_advanced_shell_is_an_error_not_an_empty_table(fake_ssh):
    FakeSSHClient.channel = FakeChannel(shell=False)
    with pytest.raises(RuntimeError, match="full admin"):
        fetch_arp_ssh(CONFIG)
    assert fake_ssh.now < 60  # gave up after the menu timeouts


def test_missing_table_is_an_error(fake_ssh):
    FakeSSHClient.channel = FakeChannel(answer="__GWLESS_ARP__\ncat: can't open\n__GWLESS_END__\n# ")
    with pytest.raises(RuntimeError, match="ARP table"):
        fetch_arp_ssh(CONFIG)
