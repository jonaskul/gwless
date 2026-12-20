"""Names for hosts with a fixed IP: Proxmox guests and NetBIOS."""
import socket
import struct
import threading

import pytest

import backend.proxmox as proxmox
import backend.rdns as rdns


# ---------------------------------------------------------------------------
# Proxmox
# ---------------------------------------------------------------------------

def test_macs_from_qemu_and_lxc_net_lines():
    cfg = {
        "net0": "virtio=BC:24:11:4C:F9:6D,bridge=vmbr0,firewall=1",
        "net1": "name=eth1,bridge=vmbr1,hwaddr=BC:24:11:5A:E8:3A,ip=dhcp,type=veth",
        "net2": "e1000=bc:24:11:00:00:01,bridge=vmbr0",
        "net3": "e1000-82540em=BC:24:11:00:00:02,bridge=vmbr0",
        "net4": "ne2k_pci=BC:24:11:00:00:03,bridge=vmbr0",
        "netx": "virtio=BC:24:11:FF:FF:FF",
        "name": "dynadash",
    }
    assert proxmox.macs_in_config(cfg) == ["bc:24:11:4c:f9:6d", "bc:24:11:5a:e8:3a", "bc:24:11:00:00:01",
                                           "bc:24:11:00:00:02", "bc:24:11:00:00:03"]


@pytest.mark.parametrize("host,url", [
    ("10.250.50.10", "https://10.250.50.10:8006"),
    ("https://pve.lab:8443/", "https://pve.lab:8443"),
    ("pve.lab", "https://pve.lab:8006"),
    ("fd00::10", "https://[fd00::10]:8006"),
    ("[fd00::10]:8443", "https://[fd00::10]:8443"),
])
def test_base_url(host, url):
    assert proxmox._base_url(host) == url


def test_plain_http_is_refused():
    with pytest.raises(ValueError, match="https"):
        proxmox._base_url("http://10.250.50.10:8006")


class FakeResponse:
    def __init__(self, status, data=None):
        self.status_code, self._data = status, data

    def json(self):
        return {"data": self._data}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(self.status_code)


def _fake_api(monkeypatch, routes, seen):
    def get(self, url, timeout):
        seen.append((url, self.headers["Authorization"], self.verify))
        path = url.split("/api2/json", 1)[1]
        return routes.get(path, FakeResponse(404))
    monkeypatch.setattr(proxmox.requests.Session, "get", get)


CFG = {"host": "10.250.50.10", "token_id": "gwless@pve!gwless", "token_secret": "s3cret"}


def test_guest_names_by_mac(monkeypatch):
    seen = []
    _fake_api(monkeypatch, {
        "/cluster/resources?type=vm": FakeResponse(200, [
            {"vmid": 210, "node": "pve", "type": "lxc", "name": "dynadash"},
            {"vmid": 101, "node": "pve", "type": "qemu", "name": "win11"},
            {"vmid": 9000, "node": "pve", "type": "qemu", "name": "tmpl", "template": 1},
        ]),
        "/nodes/pve/lxc/210/config": FakeResponse(200, {"hostname": "dynadash",
            "net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:5A:E8:3A,ip=10.250.50.64/24"}),
        "/nodes/pve/qemu/101/config": FakeResponse(200, {"net0": "virtio=BC:24:11:4C:F9:6D,bridge=vmbr0"}),
    }, seen)
    assert proxmox.fetch_guest_names(CFG) == {
        "bc:24:11:5a:e8:3a": {"name": "dynadash", "vmid": 210, "node": "pve", "type": "lxc"},
        "bc:24:11:4c:f9:6d": {"name": "win11", "vmid": 101, "node": "pve", "type": "qemu"},
    }
    assert seen[0] == ("https://10.250.50.10:8006/api2/json/cluster/resources?type=vm",
                       "PVEAPIToken=gwless@pve!gwless=s3cret", False)
    assert not any("9000" in url for url, _, _ in seen)  # templates are skipped


@pytest.mark.parametrize("status,error,message", [(401, RuntimeError, "refused the API token"),
                                                  (403, PermissionError, "VM.Audit on /vms")])
def test_token_errors_say_what_to_fix(monkeypatch, status, error, message):
    _fake_api(monkeypatch, {"/cluster/resources?type=vm": FakeResponse(status)}, [])
    with pytest.raises(error, match=message):
        proxmox.fetch_guest_names(CFG)


def test_a_guest_the_token_may_not_read_is_only_skipped(monkeypatch):
    _fake_api(monkeypatch, {
        "/cluster/resources?type=vm": FakeResponse(200, [
            {"vmid": 210, "node": "pve", "type": "lxc", "name": "dynadash"},
            {"vmid": 666, "node": "pve", "type": "qemu", "name": "secret"},
        ]),
        "/nodes/pve/lxc/210/config": FakeResponse(200, {"net0": "name=eth0,hwaddr=BC:24:11:5A:E8:3A"}),
        "/nodes/pve/qemu/666/config": FakeResponse(403),
    }, [])
    assert list(proxmox.fetch_guest_names(CFG)) == ["bc:24:11:5a:e8:3a"]


@pytest.mark.parametrize("change", [{"host": ""}, {"token_id": "gwless@pve"}, {"token_secret": ""}])
def test_settings_are_checked_first(change):
    with pytest.raises(ValueError):
        proxmox.fetch_guest_names({**CFG, **change})


# ---------------------------------------------------------------------------
# NetBIOS
# ---------------------------------------------------------------------------

def _node_status_reply(tid: bytes, names) -> bytes:
    rdata = bytes([len(names)])
    for name, suffix, flags in names:
        rdata += name.ljust(15).encode() + bytes([suffix]) + struct.pack(">H", flags)
    rdata += b"\x00" * 46  # statistics
    return (tid + b"\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00" + rdns._NBSTAT_NAME
            + b"\x00\x21\x00\x01" + b"\x00\x00\x00\x00" + struct.pack(">H", len(rdata)) + rdata)


def test_node_status_gives_the_workstation_name():
    tid = b"\x12\x34"
    reply = _node_status_reply(tid, [("WORKGROUP", 0x00, 0x8400), ("VEEAMREPO01", 0x00, 0x0400),
                                     ("VEEAMREPO01", 0x20, 0x0400)])
    assert rdns.parse_node_status(reply, tid) == "veeamrepo01"
    assert rdns.parse_node_status(reply, b"\x00\x00") == ""   # someone else's answer
    assert rdns.parse_node_status(reply[:40], tid) == ""


def test_netbios_query_against_a_fake_host():
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    port = server.getsockname()[1]
    got = []

    def answer():
        data, addr = server.recvfrom(1024)
        got.append(data)
        server.sendto(_node_status_reply(data[:2], [("VEEAMREPO01", 0x00, 0x0400)]), addr)

    t = threading.Thread(target=answer, daemon=True)
    t.start()
    assert rdns.netbios_name("127.0.0.1", port=port) == "veeamrepo01"
    t.join(2)
    server.close()
    # the request asks for "*" with type NBSTAT
    assert got[0].endswith(b"\x20CK" + b"AA" * 15 + b"\x00\x00\x21\x00\x01")


def test_a_netbios_answer_from_another_address_is_ignored():
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    other = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    other.bind(("127.0.0.1", 0))

    def answer():
        data, addr = server.recvfrom(1024)
        other.sendto(_node_status_reply(data[:2], [("EVIL", 0x00, 0x0400)]), addr)

    t = threading.Thread(target=answer, daemon=True)
    t.start()
    assert rdns.netbios_name("127.0.0.1", port=server.getsockname()[1], timeout=0.5) == ""
    t.join(2)
    server.close()
    other.close()


def test_no_netbios_answer_is_no_name():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        assert rdns.netbios_name("127.0.0.1", port=port, timeout=0.2) == ""
