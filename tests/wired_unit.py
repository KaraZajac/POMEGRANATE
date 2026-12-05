#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the wired-L2 discovery parser (no emulator).

    tests/wired_unit.py

Builds synthetic Ethernet / 802.1Q / LLDP / CDP frames and checks the parser
reads them: VLAN tags (single and stacked) and the 802.3 length field; an LLDP
announcement's chassis/port, system name and description, capabilities,
management address, and port VLAN and VLAN names; a CDP announcement's device,
port, platform, native VLAN, VTP domain and addresses; the uniform `neighbour`
view for each; and that a short, non-discovery, or malformed frame fails closed
rather than raising. Pure, standard library only, well under a second.
"""
import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import wired                         # noqa: E402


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
    """an Ethernet frame; @et the EtherType or 802.3 length; @tags a list of
    VLAN ids to insert as 802.1Q C-TAGs (outermost first)."""
    out = macb(dst) + macb(src)
    for vid in tags:
        out += struct.pack("!HH", wired.ETH_8021Q, vid & 0x0FFF)
    return out + struct.pack("!H", et) + payload


def ltlv(t, v):
    return struct.pack("!H", (t << 9) | len(v)) + v


def lldp_pdu():
    return (ltlv(1, bytes([4]) + macb("00:11:22:33:44:55"))      # chassis = MAC
            + ltlv(2, bytes([7]) + b"Gi0/1")                     # port = local
            + ltlv(3, struct.pack("!H", 120))                    # ttl
            + ltlv(4, b"uplink to core")                         # port desc
            + ltlv(5, b"switch01")                               # system name
            + ltlv(6, b"Cisco IOS 15.2")                         # system desc
            + ltlv(7, struct.pack("!HH", 0x14, 0x14))            # caps bridge+router
            + ltlv(8, bytes([5, 1]) + bytes([10, 0, 0, 1])       # mgmt IPv4
                   + bytes([2]) + struct.pack("!I", 1) + bytes([0]))
            + ltlv(127, wired.OUI_8021 + bytes([1]) + struct.pack("!H", 10))
            + ltlv(127, wired.OUI_8021 + bytes([3]) + struct.pack("!H", 20)
                   + bytes([5]) + b"SALES")
            + ltlv(0, b""))


def ctlv(t, v):
    return struct.pack("!HH", t, len(v) + 4) + v


def cdp_pdu():
    return (bytes([2, 180, 0, 0])                                # ver/ttl/cksum
            + ctlv(0x0001, b"switch01.example")                  # device id
            + ctlv(0x0003, b"GigabitEthernet0/1")                # port id
            + ctlv(0x0006, b"cisco WS-C3560")                    # platform
            + ctlv(0x0005, b"IOS 15.0")                          # software
            + ctlv(0x000A, struct.pack("!H", 99))                # native vlan
            + ctlv(0x0009, b"CORP")                              # vtp domain
            + ctlv(0x0004, struct.pack("!I", 0x29))              # capabilities
            + ctlv(0x0002, struct.pack("!I", 1) + bytes([1, 1, 0xcc])
                   + struct.pack("!H", 4) + bytes([10, 0, 0, 254])))  # address


LLC_SNAP_CDP = b"\xaa\xaa\x03\x00\x00\x0c\x20\x00"


def main():
    c = Checks()

    # 1. plain Ethernet II
    f = wired.parse_ethernet(eth("ff:ff:ff:ff:ff:ff", "00:11:22:33:44:55",
                                 0x0800, b"ip..."))
    c("a plain Ethernet II frame parses (dst/src/ethertype)",
      f.ok and f.dst == "ff:ff:ff:ff:ff:ff" and f.src == "00:11:22:33:44:55"
      and f.ethertype == 0x0800 and not f.vlans and not f.is_8023, f"f={f.ok}")

    # 2. a single 802.1Q tag
    f = wired.parse_ethernet(eth("01:80:c2:00:00:0e", "00:11:22:33:44:55",
                                 wired.ETH_LLDP, b"x", tags=[42]))
    c("an 802.1Q tag is peeled and the inner EtherType exposed",
      f.ok and len(f.vlans) == 1 and f.vlans[0]["vid"] == 42
      and f.ethertype == wired.ETH_LLDP, f"vlans={f.vlans} et={f.ethertype}")

    # 3. stacked (QinQ) tags
    f = wired.parse_ethernet(eth("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55",
                                 0x0800, tags=[100, 200]))
    c("stacked VLAN tags are both read, outermost first",
      f.ok and [v["vid"] for v in f.vlans] == [100, 200]
      and f.ethertype == 0x0800, f"vlans={[v['vid'] for v in f.vlans]}")

    # 4. an 802.3 length field (LLC framing)
    f = wired.parse_ethernet(eth(wired.CDP_MULTICAST, "00:11:22:33:44:55",
                                 len(LLC_SNAP_CDP + cdp_pdu()),
                                 LLC_SNAP_CDP + cdp_pdu()))
    c("an 802.3 length field reads as LLC framing (ethertype None)",
      f.ok and f.is_8023 and f.ethertype is None, f"is_8023={f.is_8023}")

    # 5. a short buffer fails closed
    c("a short/empty frame fails closed, no raise",
      not wired.parse_ethernet(b"\x00\x01\x02").ok
      and not wired.parse_ethernet(b"").ok
      and not wired.parse_ethernet(None).ok)

    # 6-9. LLDP fields
    L = wired.parse_lldp(lldp_pdu())
    c("LLDP chassis (MAC), port, ttl and names parse",
      L.ok and L.chassis_id == "00:11:22:33:44:55" and L.port_id == "Gi0/1"
      and L.ttl == 120 and L.system_name == "switch01"
      and L.system_desc == "Cisco IOS 15.2" and L.port_desc == "uplink to core",
      f"L={L.chassis_id}/{L.port_id}/{L.ttl}/{L.system_name}")
    c("LLDP capabilities decode (bridge and router enabled)",
      "bridge" in L.caps and "router" in L.caps, f"caps={L.caps}")
    c("LLDP management address (IPv4) parses",
      L.mgmt_addrs == ["10.0.0.1"], f"mgmt={L.mgmt_addrs}")
    c("LLDP 802.1 port VLAN and VLAN name parse",
      L.port_vlan_id == 10 and L.vlan_names.get(20) == "SALES",
      f"pvid={L.port_vlan_id} names={L.vlan_names}")

    # 10. LLDP fails closed on garbage
    c("LLDP fails closed on a truncated TLV, no raise",
      not wired.parse_lldp(b"\x02\xff\xff").ok
      and isinstance(wired.parse_lldp(b"").ok, bool))

    # 11-12. CDP fields (with and without the LLC/SNAP prefix)
    cc = wired.parse_cdp(LLC_SNAP_CDP + cdp_pdu())
    c("CDP device/port/platform/native-VLAN/VTP parse (through LLC/SNAP)",
      cc.ok and cc.device_id == "switch01.example"
      and cc.port_id == "GigabitEthernet0/1" and cc.platform == "cisco WS-C3560"
      and cc.native_vlan == 99 and cc.vtp_domain == "CORP"
      and cc.software == "IOS 15.0", f"cc={cc.device_id}/{cc.native_vlan}")
    c("CDP addresses parse, and the PDU parses without LLC/SNAP too",
      cc.addrs == ["10.0.0.254"]
      and wired.parse_cdp(cdp_pdu()).device_id == "switch01.example",
      f"addrs={cc.addrs}")

    # 13. the uniform neighbour view for LLDP and CDP
    nl = wired.neighbour(eth(wired.LLDP_MULTICAST, "00:11:22:33:44:55",
                             wired.ETH_LLDP, lldp_pdu(), tags=[7]))
    nc = wired.neighbour(eth(wired.CDP_MULTICAST, "00:11:22:33:44:55",
                             len(LLC_SNAP_CDP + cdp_pdu()),
                             LLC_SNAP_CDP + cdp_pdu()))
    c("neighbour() yields a uniform view for LLDP and CDP",
      nl and nl["proto"] == "lldp" and nl["device"] == "switch01"
      and nl["native_vlan"] == 10 and nl["mgmt"] == ["10.0.0.1"]
      and nl["tagged_vlans"] == [7]
      and nc and nc["proto"] == "cdp" and nc["device"] == "switch01.example"
      and nc["native_vlan"] == 99, f"nl={nl} nc={nc}")

    # 14. neighbour() returns None for non-discovery / garbage, no raise
    c("neighbour() returns None for a non-discovery or malformed frame",
      wired.neighbour(eth("ff:ff:ff:ff:ff:ff", "00:11:22:33:44:55", 0x0800,
                          b"just ip")) is None
      and wired.neighbour(b"\x00\x01") is None
      and wired.neighbour(b"") is None)

    n = 14
    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed, {n} checks")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
