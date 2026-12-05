#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the wired-recon module (no emulator).

    tests/wiredrecon_unit.py

The module's picture is pure (fed parsed frames, no socket), so these checks feed
it synthetic LLDP / CDP / VLAN-tagged frames and assert the neighbour and VLAN
tables, dedup, and a JSON-safe snapshot; that it declares itself correctly and
refuses to start with no target wired port; and that the core serves it as an
open `wired` op and lists it as a module. Standard library only.
"""
import json
import pathlib
import socket
import struct
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import daemon as dmod                # noqa: E402
from pomegranate import wired                         # noqa: E402
from pomegranate import wiredrecon                    # noqa: E402
from pomegranate.module import ModuleError            # noqa: E402


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


def macb(s):
    return bytes(int(x, 16) for x in s.split(":"))


def eth(dst, src, et, payload=b"", tags=()):
    out = macb(dst) + macb(src)
    for vid in tags:
        out += struct.pack("!HH", wired.ETH_8021Q, vid & 0x0FFF)
    return out + struct.pack("!H", et) + payload


def ltlv(t, v):
    return struct.pack("!H", (t << 9) | len(v)) + v


def lldp_frame():
    pdu = (ltlv(1, bytes([4]) + macb("00:11:22:33:44:55"))
           + ltlv(2, bytes([7]) + b"Gi0/2")
           + ltlv(3, struct.pack("!H", 120))
           + ltlv(5, b"core-sw")
           + ltlv(8, bytes([5, 1]) + bytes([10, 0, 0, 1]) + bytes([2])
                  + struct.pack("!I", 1) + bytes([0]))
           + ltlv(127, wired.OUI_8021 + bytes([1]) + struct.pack("!H", 10))
           + ltlv(0, b""))
    return eth(wired.LLDP_MULTICAST, "00:11:22:33:44:55", wired.ETH_LLDP, pdu)


def ctlv(t, v):
    return struct.pack("!HH", t, len(v) + 4) + v


def cdp_frame():
    pdu = (bytes([2, 180, 0, 0]) + ctlv(1, b"edge-sw") + ctlv(3, b"Fa0/3")
           + ctlv(6, b"cisco 2960") + ctlv(0x000A, struct.pack("!H", 99)))
    body = b"\xaa\xaa\x03\x00\x00\x0c\x20\x00" + pdu
    return eth(wired.CDP_MULTICAST, "aa:bb:cc:00:00:03", len(body), body)


def dhcp_offer_frame():
    cmac = macb("12:34:56:78:9a:bc")
    bootp = (struct.pack("!BBBB", 2, 1, 6, 0) + struct.pack("!I", 0x1234)
             + struct.pack("!HH", 0, 0)
             + socket.inet_aton("0.0.0.0") + socket.inet_aton("192.168.1.50")
             + socket.inet_aton("192.168.1.1") + socket.inet_aton("0.0.0.0")
             + cmac + b"\x00" * 10 + b"\x00" * 192 + b"\x63\x82\x53\x63"
             + bytes([53, 1, 2])                          # offer
             + bytes([54, 4]) + socket.inet_aton("192.168.1.1")
             + bytes([1, 4]) + socket.inet_aton("255.255.255.0")
             + bytes([3, 4]) + socket.inet_aton("192.168.1.1")
             + bytes([6, 4]) + socket.inet_aton("8.8.8.8")
             + bytes([15, 10]) + b"corp.local"
             + bytes([51, 4]) + struct.pack("!I", 86400) + bytes([255]))
    udp = struct.pack("!HHHH", 67, 68, 8 + len(bootp), 0) + bootp
    ip = (struct.pack("!BBH", 0x45, 0, 20 + len(udp)) + struct.pack("!HH", 0, 0)
          + struct.pack("!BBH", 64, 17, 0) + socket.inet_aton("192.168.1.1")
          + socket.inet_aton("255.255.255.255") + udp)
    return eth("ff:ff:ff:ff:ff:ff", "00:de:ad:be:ef:01", 0x0800, ip)


def ipv4_frame(src_mac, src_ip):
    ip = (struct.pack("!BBH", 0x45, 0, 28) + struct.pack("!HH", 0, 0)
          + struct.pack("!BBH", 64, 6, 0) + socket.inet_aton(src_ip)
          + socket.inet_aton("192.168.1.1") + b"\x00" * 8)
    return eth("aa:bb:cc:dd:ee:ff", src_mac, 0x0800, ip)


def arp_frame(sender_mac, sender_ip):
    arp = (struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + macb(sender_mac)
           + socket.inet_aton(sender_ip) + macb("00:00:00:00:00:00")
           + socket.inet_aton("192.168.1.1"))
    return eth("ff:ff:ff:ff:ff:ff", sender_mac, 0x0806, arp)


class FakeCore:
    def __init__(self, state_dir):
        self.state_dir = state_dir


def main():
    c = Checks()

    # 1. the module declares itself
    m = wiredrecon.WiredRecon(FakeCore("/nonexistent"))
    desc = m.describe()
    c("wired-recon declares itself: both side, needs target, transmits nothing",
      desc["name"] == "wired-recon" and desc["side"] == "both"
      and desc["interfaces"] == ["target"] and desc["transmits"] is False,
      f"desc={desc}")

    # 2-3. the picture folds LLDP and CDP neighbours
    p = wiredrecon.Picture()
    p.update(lldp_frame(), now=100)
    p.update(cdp_frame(), now=101)
    snap = p.snapshot()
    nbs = {n["device"]: n for n in snap["neighbours"]}
    c("an LLDP neighbour folds in (device, port, native VLAN, management)",
      "core-sw" in nbs and nbs["core-sw"]["proto"] == "lldp"
      and nbs["core-sw"]["port"] == "Gi0/2"
      and nbs["core-sw"]["native_vlan"] == 10
      and nbs["core-sw"]["mgmt"] == ["10.0.0.1"], f"nbs={list(nbs)}")
    c("a CDP neighbour folds in (device, port, platform, native VLAN)",
      "edge-sw" in nbs and nbs["edge-sw"]["proto"] == "cdp"
      and nbs["edge-sw"]["port"] == "Fa0/3"
      and nbs["edge-sw"]["platform"] == "cisco 2960"
      and nbs["edge-sw"]["native_vlan"] == 99, f"edge={nbs.get('edge-sw')}")

    # 4. VLANs recorded, with their source; native VLANs from the discovery
    vl = {v["vid"]: v for v in snap["vlans"]}
    c("VLANs are recorded with their source (LLDP and CDP natives)",
      vl.get(10) and "lldp-native" in vl[10]["sources"]
      and vl.get(99) and "cdp-native" in vl[99]["sources"], f"vlans={vl}")

    # 5. a plain VLAN-tagged frame records the tag, adds no neighbour
    p.update(eth("ff:ff:ff:ff:ff:ff", "de:ad:be:ef:00:01", 0x0800, b"ip",
                 tags=[50]), now=102)
    snap = p.snapshot()
    vl = {v["vid"]: v for v in snap["vlans"]}
    c("a VLAN-tagged data frame records the tag and adds no neighbour",
      vl.get(50) and vl[50]["sources"] == ["tag"]
      and len(snap["neighbours"]) == 2, f"vlan50={vl.get(50)}")

    # 6. dedup: the same neighbour seen again bumps count, not the table
    p.update(lldp_frame(), now=110)
    snap = p.snapshot()
    core = next(n for n in snap["neighbours"] if n["device"] == "core-sw")
    c("seeing a neighbour again bumps its count and last_seen, not the table",
      len(snap["neighbours"]) == 2 and core["count"] == 2
      and core["last_seen"] == 110, f"count={core['count']}")

    # 7. garbage is ignored and the snapshot is JSON-safe (no sets)
    p.update(b"\x00\x01", now=111)
    p.update(b"", now=111)
    c("a short/garbage frame is ignored and the snapshot is JSON-serialisable",
      json.dumps(p.snapshot()) and isinstance(snap["vlans"][0]["sources"], list))

    # 8. a DHCP offer on the wire reveals the network
    p.update(dhcp_offer_frame(), now=120)
    net = p.snapshot()["network"]
    c("a DHCP offer reveals the network (offered IP, mask, gateway, DNS, lease)",
      net and net["offered_ip"] == "192.168.1.50"
      and net["subnet"] == "255.255.255.0" and net["routers"] == ["192.168.1.1"]
      and net["dns"] == ["8.8.8.8"] and net["domain"] == "corp.local"
      and net["lease"] == 86400, f"net={net}")

    # 9. IPv4 and ARP frames populate the host inventory (mac -> IPs)
    p.update(ipv4_frame("12:34:56:78:9a:bc", "192.168.1.50"), now=121)
    p.update(arp_frame("12:34:56:00:00:60", "192.168.1.60"), now=121)
    hosts = {h["mac"]: h for h in p.snapshot()["hosts"]}
    c("IPv4 and ARP frames populate the host inventory",
      hosts.get("12:34:56:78:9a:bc", {}).get("ips") == ["192.168.1.50"]
      and hosts.get("12:34:56:00:00:60", {}).get("ips") == ["192.168.1.60"],
      f"hosts={list(hosts)}")

    # 10. the pure helpers: dhcp_on_wire reads the offer, host_of is IP-only
    dw = wired.dhcp_on_wire(dhcp_offer_frame())
    c("wired.dhcp_on_wire reads the offer; host_of is IP-bearing frames only",
      dw and dw["msgtype"] == "offer" and dw["client_mac"] == "12:34:56:78:9a:bc"
      and wired.host_of(ipv4_frame("00:11:22:33:44:55", "10.0.0.9"))
          == ("00:11:22:33:44:55", "10.0.0.9")
      and wired.host_of(lldp_frame()) is None, f"dw={dw}")

    # 8. start refuses with no target wired port (before touching a socket)
    with tempfile.TemporaryDirectory() as tmp:
        m2 = wiredrecon.WiredRecon(FakeCore(tmp))
        try:
            m2.start()
            started = True
        except ModuleError:
            started = False
        c("start refuses when no Ethernet port has the target role",
          started is False and not m2.running())

    # 9-10. the core serves it as an open op and lists it as a module
    with tempfile.TemporaryDirectory() as tmp:
        d = dmod.Daemon(sock=str(pathlib.Path(tmp) / "s.sock"), state_dir=tmp)
        w = d.handle({"op": "wired"}, authenticated=False)      # open op
        c("the core serves `wired` with no token (an open read op)",
          w.get("ok") and w.get("status", {}).get("listening") is False
          and w.get("neighbours") == [] and w.get("vlans") == []
          and w.get("network") is None and w.get("hosts") == [], f"w={w}")
        mods = d.handle({"op": "modules"}, authenticated=False).get("modules", [])
        names = {x["name"] for x in mods}
        c("wired-recon is registered and listed among the modules",
          "wired-recon" in names, f"names={sorted(names)}")

    n = 13
    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed, {n} checks")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
