# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""A clean-room wired-L2 discovery parser — the eyes of wired recon.

On a wired segment the switch and its neighbours announce themselves, unasked,
in link-layer discovery frames: LLDP (IEEE 802.1AB, EtherType 0x88cc) and Cisco's
CDP (over 802.3 LLC/SNAP, to 01:00:0c:cc:cc:cc). They carry the switch's name and
model, the port you are plugged into, its native/management VLAN, and management
addresses — the map of a wired network you get just by listening. This module
turns those bytes into structured neighbours, and reads the 802.1Q tags that
reveal the VLANs on the wire. POMEGRANATE's own parser, on the published formats.

Pure and defensive, like the 802.11 parser (`dot11.py`): every accessor is
bounds-checked and a short or malformed frame yields an object with `ok` false
rather than raising. DHCP on the wire is parsed by the existing `dhcp` codec; the
wired-recon module (M7) folds all of these into one picture.
"""
import struct

ETH_LLDP = 0x88CC
ETH_8021Q = 0x8100          # a VLAN tag (C-TAG)
ETH_8021AD = 0x88A8         # a stacked/service VLAN tag (S-TAG, QinQ)
CDP_MULTICAST = "01:00:0c:cc:cc:cc"
LLDP_MULTICAST = "01:80:c2:00:00:0e"
OUI_8021 = b"\x00\x80\xc2"  # IEEE 802.1 org-specific LLDP TLVs (VLAN info)


def _mac(b):
    return ":".join("%02x" % x for x in b) if len(b) == 6 else b.hex()


def _text(b):
    return b.split(b"\x00", 1)[0].decode("utf-8", "replace").rstrip()


# --- Ethernet + 802.1Q ----------------------------------------------------

class EthFrame:
    __slots__ = ("ok", "dst", "src", "ethertype", "vlans", "payload", "is_8023")

    def __init__(self):
        self.ok = False
        self.dst = self.src = ""
        self.ethertype = None       # the inner EtherType, or None for 802.3/LLC
        self.vlans = []             # [{"vid","pcp","dei"}] outermost first
        self.payload = b""
        self.is_8023 = False        # a length field (<= 1500), i.e. LLC framing


def parse_ethernet(data):
    """parse an Ethernet II / 802.1Q / 802.3 frame header. VLAN tags (C-TAG and
    stacked S-TAG) are peeled and listed; `ethertype` is the inner type, or None
    when the field is an 802.3 length (LLC framing, as CDP uses)."""
    f = EthFrame()
    if data is None or len(data) < 14:
        return f
    f.dst, f.src = _mac(data[0:6]), _mac(data[6:12])
    at = 12
    try:
        et = struct.unpack_from("!H", data, at)[0]
        at += 2
        while et in (ETH_8021Q, ETH_8021AD):
            tci = struct.unpack_from("!H", data, at)[0]
            at += 2
            f.vlans.append({"vid": tci & 0x0FFF, "pcp": (tci >> 13) & 0x7,
                            "dei": (tci >> 12) & 0x1})
            et = struct.unpack_from("!H", data, at)[0]
            at += 2
    except struct.error:
        return f
    if et <= 0x05DC:                # a length, not an EtherType -> 802.3 + LLC
        f.is_8023 = True
        f.ethertype = None
    else:
        f.ethertype = et
    f.payload = data[at:]
    f.ok = True
    return f


# --- LLDP (IEEE 802.1AB) ---------------------------------------------------

class LLDP:
    __slots__ = ("ok", "chassis_id", "port_id", "ttl", "port_desc",
                 "system_name", "system_desc", "caps", "mgmt_addrs",
                 "port_vlan_id", "vlan_names")

    def __init__(self):
        self.ok = False
        self.chassis_id = self.port_id = ""
        self.ttl = None
        self.port_desc = self.system_name = self.system_desc = ""
        self.caps = []              # enabled capability names
        self.mgmt_addrs = []        # ["10.0.0.1", ...]
        self.port_vlan_id = None    # the port's native VLAN (802.1 subtype 1)
        self.vlan_names = {}        # {vid: name} (802.1 subtype 3)


_LLDP_CAPS = ["other", "repeater", "bridge", "wlan-ap", "router", "phone",
              "docsis", "station"]


def _id_str(subtype, val):
    """render a chassis/port id by its subtype: MAC (4/3), network addr, else
    text, falling back to hex."""
    if subtype in (3, 4) and len(val) == 6:         # MAC address
        return _mac(val)
    if subtype == 5 and val and val[0] == 1 and len(val) == 5:  # IPv4 mgmt
        return ".".join(str(x) for x in val[1:5])
    try:
        s = val.decode("utf-8")
        if s.isprintable():
            return s.rstrip()
    except UnicodeDecodeError:
        pass
    return val.hex()


def parse_lldp(payload):
    """parse an LLDP PDU (the bytes after EtherType 0x88cc)."""
    L = LLDP()
    at, n = 0, len(payload)
    seen_end = False
    while at + 2 <= n:
        hdr = struct.unpack_from("!H", payload, at)[0]
        ttype, tlen = hdr >> 9, hdr & 0x1FF
        at += 2
        if ttype == 0:                              # end of LLDPDU
            seen_end = True
            break
        if at + tlen > n:
            break
        val = payload[at:at + tlen]
        at += tlen
        if ttype == 1 and tlen >= 2:
            L.chassis_id = _id_str(val[0], val[1:])
        elif ttype == 2 and tlen >= 2:
            L.port_id = _id_str(val[0], val[1:])
        elif ttype == 3 and tlen >= 2:
            L.ttl = struct.unpack("!H", val[:2])[0]
        elif ttype == 4:
            L.port_desc = _text(val)
        elif ttype == 5:
            L.system_name = _text(val)
        elif ttype == 6:
            L.system_desc = _text(val)
        elif ttype == 7 and tlen >= 4:
            enabled = struct.unpack("!H", val[2:4])[0]
            L.caps = [name for i, name in enumerate(_LLDP_CAPS)
                      if enabled & (1 << i)]
        elif ttype == 8 and tlen >= 1:
            alen = val[0]
            if 1 <= alen <= tlen - 1 and len(val) >= 1 + alen:
                atype, addr = val[1], val[2:1 + alen]
                if atype == 1 and len(addr) == 4:
                    L.mgmt_addrs.append(".".join(str(x) for x in addr))
                elif atype == 2 and len(addr) == 16:
                    L.mgmt_addrs.append(":".join(
                        addr[i:i + 2].hex() for i in range(0, 16, 2)))
        elif ttype == 127 and tlen >= 4 and val[:3] == OUI_8021:
            sub = val[3]
            if sub == 1 and tlen >= 6:              # port VLAN id
                L.port_vlan_id = struct.unpack("!H", val[4:6])[0]
            elif sub == 3 and tlen >= 7:            # VLAN name
                vid = struct.unpack("!H", val[4:6])[0]
                nlen = val[6]
                L.vlan_names[vid] = _text(val[7:7 + nlen])
    L.ok = seen_end or bool(L.chassis_id or L.system_name)
    return L


# --- CDP (Cisco Discovery Protocol) ---------------------------------------

class CDP:
    __slots__ = ("ok", "version", "ttl", "device_id", "port_id", "platform",
                 "software", "native_vlan", "vtp_domain", "caps", "addrs")

    def __init__(self):
        self.ok = False
        self.version = self.ttl = None
        self.device_id = self.port_id = self.platform = ""
        self.software = self.vtp_domain = ""
        self.native_vlan = None
        self.caps = None            # the raw 4-byte capability bitmap (int)
        self.addrs = []


def _strip_llc_snap(payload):
    """if @payload begins with an LLC+SNAP header for CDP (AA AA 03, OUI
    00:00:0c, PID 0x2000), return the CDP PDU after it; else return it as-is."""
    if len(payload) >= 8 and payload[0:3] == b"\xaa\xaa\x03" \
            and payload[3:6] == b"\x00\x00\x0c" and payload[6:8] == b"\x20\x00":
        return payload[8:]
    return payload


def parse_cdp(payload):
    """parse a CDP frame; @payload may include the leading LLC/SNAP header (as
    an 802.3 frame's payload does) or be the CDP PDU itself."""
    c = CDP()
    pdu = _strip_llc_snap(payload)
    if len(pdu) < 4:
        return c
    c.version, c.ttl = pdu[0], pdu[1]
    at, n = 4, len(pdu)                             # skip version/ttl/checksum
    while at + 4 <= n:
        ttype, tlen = struct.unpack_from("!HH", pdu, at)
        if tlen < 4 or at + tlen > n:
            break
        val = pdu[at + 4:at + tlen]
        at += tlen
        if ttype == 0x0001:
            c.device_id = _text(val)
        elif ttype == 0x0003:
            c.port_id = _text(val)
        elif ttype == 0x0004 and len(val) >= 4:
            c.caps = struct.unpack("!I", val[:4])[0]
        elif ttype == 0x0005:
            c.software = _text(val)
        elif ttype == 0x0006:
            c.platform = _text(val)
        elif ttype == 0x0009:
            c.vtp_domain = _text(val)
        elif ttype == 0x000A and len(val) >= 2:
            c.native_vlan = struct.unpack("!H", val[:2])[0]
        elif ttype == 0x0002:                       # addresses
            c.addrs = _cdp_addresses(val)
    c.ok = bool(c.device_id or c.version)
    return c


def _cdp_addresses(val):
    """the IPv4/IPv6 addresses in a CDP Addresses TLV value."""
    out = []
    if len(val) < 4:
        return out
    count = struct.unpack("!I", val[:4])[0]
    at = 4
    for _ in range(min(count, 16)):
        if at + 5 > len(val):
            break
        plen = val[at + 1]
        proto = val[at + 2:at + 2 + plen]
        at += 2 + plen
        if at + 2 > len(val):
            break
        alen = struct.unpack("!H", val[at:at + 2])[0]
        addr = val[at + 2:at + 2 + alen]
        at += 2 + alen
        if alen == 4:
            out.append(".".join(str(x) for x in addr))
        elif alen == 16:
            out.append(":".join(addr[i:i + 2].hex() for i in range(0, 16, 2)))
    return out


# --- one neighbour, from whichever protocol ------------------------------

def neighbour(data):
    """parse an Ethernet frame and, if it is an LLDP or CDP announcement, return
    a uniform neighbour dict; else None. The one entry wired recon folds in."""
    f = parse_ethernet(data)
    if not f.ok:
        return None
    vlans = [v["vid"] for v in f.vlans]
    if f.ethertype == ETH_LLDP:
        L = parse_lldp(f.payload)
        if not L.ok:
            return None
        return {"proto": "lldp", "device": L.system_name or L.chassis_id,
                "port": L.port_id, "platform": L.system_desc,
                "native_vlan": L.port_vlan_id, "mgmt": L.mgmt_addrs,
                "caps": L.caps, "tagged_vlans": vlans, "src": f.src}
    if f.is_8023 and f.dst.lower() == CDP_MULTICAST:
        c = parse_cdp(f.payload)
        if not c.ok:
            return None
        return {"proto": "cdp", "device": c.device_id, "port": c.port_id,
                "platform": c.platform, "native_vlan": c.native_vlan,
                "mgmt": c.addrs, "caps": c.caps, "vtp_domain": c.vtp_domain,
                "tagged_vlans": vlans, "src": f.src}
    return None
