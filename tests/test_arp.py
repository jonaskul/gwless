"""Tests for parsing the firewall's ARP table (/proc/net/arp over SSH)."""
from backend.sophos import parse_proc_net_arp

# What the advanced shell prints: the echoed command, the table, the prompt.
RAW = """cat /proc/net/arp
IP address       HW type     Flags       HW address            Mask     Device
10.250.50.93     0x1         0x2         00:15:5D:32:0A:01     *        Port2.50
10.250.50.20     0x1         0x0         00:00:00:00:00:00     *        Port2.50
10.2.91.133      0x1         0x2         fc:3c:d7:07:77:bb     *        Port2.91
192.168.1.10     0x1         0x6         aa:bb:cc:00:11:22     *        Port1
84.208.20.1      0x1         0x2         00:11:22:33:44:55     *        Port8
10.250.50.93     0x1         0x2         00:15:5d:32:0a:01     *        Port2.50
XGS107_XN01_SFOS 22.0.0 GA# """


def test_keeps_complete_private_entries():
    entries = parse_proc_net_arp(RAW)
    assert [e["ip"] for e in entries] == ["10.250.50.93", "10.2.91.133", "192.168.1.10"]


def test_mac_is_lowercase_and_vlan_comes_from_the_interface():
    first = parse_proc_net_arp(RAW)[0]
    assert first == {"ip": "10.250.50.93", "mac": "00:15:5d:32:0a:01",
                     "device": "Port2.50", "vlan": 50}


def test_untagged_interface_has_no_vlan():
    [entry] = [e for e in parse_proc_net_arp(RAW) if e["ip"] == "192.168.1.10"]
    assert entry["vlan"] is None


def test_garbage_gives_nothing():
    assert parse_proc_net_arp("") == []
    assert parse_proc_net_arp("sh: cat: not found\n# ") == []
