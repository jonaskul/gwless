"""Names for hosts with a fixed IP: PTR, then NetBIOS."""
import socket
import struct
import threading


import backend.rdns as rdns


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


def test_a_missing_name_is_looked_up_again_sooner(monkeypatch):
    submitted = []
    monkeypatch.setattr(rdns._executor, "submit", lambda fn, ip: submitted.append(ip))
    now = rdns.time.time()
    with rdns._lock:
        rdns._cache.clear()
        rdns._pending.clear()
        rdns._cache["10.0.0.1"] = ("", now - rdns.MISS_TTL_SECONDS - 1)
        rdns._cache["10.0.0.2"] = ("veeamrepo01", now - rdns.MISS_TTL_SECONDS - 1)
    assert rdns.names(["10.0.0.1", "10.0.0.2"]) == {"10.0.0.1": "", "10.0.0.2": "veeamrepo01"}
    assert submitted == ["10.0.0.1"]
    with rdns._lock:
        rdns._cache.clear()
        rdns._pending.clear()
