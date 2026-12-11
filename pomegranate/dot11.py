# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""A clean-room 802.11 (and radiotap) frame parser — the eyes of recon.

A monitor interface hands up each frame with a radiotap header (the receiver's
metadata: signal, channel, PHY) in front of the 802.11 frame itself. This module
turns those bytes into a `Frame`: the kind of frame, who sent it and to whom, the
BSSID it belongs to, and — for the management frames recon lives on — the SSID,
channel and security an access point advertises, and the device name a client
leaks in its probe. It is POMEGRANATE's own parser, standing on the published
802.11 and radiotap formats, not on any other tool.

Pure and defensive: every accessor is bounds-checked, and a short or malformed
frame yields a `Frame` with `ok` false rather than raising, because a monitor
hears plenty of both. IPv4 of the stack is elsewhere; this is layer 2.
"""
import struct

# --- radiotap -------------------------------------------------------------

# each present-bit's field, as (alignment, size) in the radiotap body
_RT_FIELDS = {
    0: (8, 8), 1: (1, 1), 2: (1, 1), 3: (2, 4), 4: (2, 2), 5: (1, 1),
    6: (1, 1), 7: (2, 2), 8: (2, 2), 9: (2, 2), 10: (1, 1), 11: (1, 1),
    12: (1, 1), 13: (1, 1), 14: (2, 2), 15: (2, 2), 16: (1, 1), 17: (1, 1),
    18: (4, 8), 19: (1, 3), 20: (4, 8), 21: (2, 12), 22: (8, 12), 23: (2, 12),
}

_RT_FLAG_FCS = 0x10         # the 802.11 frame carries a trailing 4-byte FCS
_RT_FLAG_BADFCS = 0x40      # the receiver flagged the FCS as bad


class Radiotap:
    __slots__ = ("length", "signal", "freq", "phy", "has_fcs", "bad_fcs")

    def __init__(self):
        self.length = 0
        self.signal = None      # dBm antenna signal (int), if present
        self.freq = None        # the channel's centre frequency in MHz
        self.phy = "legacy"     # legacy | ht | vht | he
        self.has_fcs = False
        self.bad_fcs = False


def parse_radiotap(buf):
    """parse @buf's radiotap header; return a `Radiotap`, or None if it is not a
    well-formed radiotap header."""
    if len(buf) < 8 or buf[0] != 0:         # version 0; byte 1 is pad
        return None
    try:
        length, present = struct.unpack_from("<HI", buf, 2)
        words = [present]
        while words[-1] & (1 << 31):        # the present bitmap can chain
            words.append(struct.unpack_from("<I", buf, 4 + 4 * len(words))[0])
    except struct.error:
        return None
    if length < 8 or length > len(buf):
        return None
    rt = Radiotap()
    rt.length = length
    at = 4 + 4 * len(words)
    try:
        for bit in range(24):
            if not present & (1 << bit):
                continue
            align, size = _RT_FIELDS[bit]
            at = (at + align - 1) // align * align
            if at + size > length:
                break
            if bit == 1:                    # flags
                flags = buf[at]
                rt.has_fcs = bool(flags & _RT_FLAG_FCS)
                rt.bad_fcs = bool(flags & _RT_FLAG_BADFCS)
            elif bit == 3:                  # channel: freq (u16) then flags
                rt.freq = struct.unpack_from("<H", buf, at)[0]
            elif bit == 5:                  # dBm antenna signal (signed)
                rt.signal = struct.unpack_from("<b", buf, at)[0]
            elif bit == 19:
                rt.phy = "ht"
            elif bit == 21:
                rt.phy = "vht"
            elif bit == 23:
                rt.phy = "he"
            at += size
    except (struct.error, IndexError):
        pass                                # keep whatever we read
    return rt


# --- 802.11 ---------------------------------------------------------------

MGMT, CTRL, DATA = 0, 1, 2

# management subtypes (type 0) and data subtypes (type 2) we name
_MGMT = {0: "assoc-req", 1: "assoc-resp", 2: "reassoc-req", 3: "reassoc-resp",
         4: "probe-req", 5: "probe-resp", 8: "beacon", 9: "atim",
         10: "disassoc", 11: "auth", 12: "deauth", 13: "action"}
_CTRL = {8: "bar", 9: "ba", 10: "ps-poll", 11: "rts", 12: "cts", 13: "ack"}
_DATA = {0: "data", 4: "null", 8: "qos-data", 12: "qos-null"}


def mac(b):
    return ":".join(f"{x:02x}" for x in b)


def ies(body):
    """yield each (element id, value) information element in @body"""
    i, n = 0, len(body)
    while i + 2 <= n:
        eid, ln = body[i], body[i + 1]
        if i + 2 + ln > n:
            break
        yield eid, body[i + 2:i + 2 + ln]
        i += 2 + ln


def freq_to_channel(freq):
    """the channel number for a centre frequency in MHz, or None"""
    if freq is None:
        return None
    if freq == 2484:
        return 14
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5
    if 5000 <= freq < 5900:
        return (freq - 5000) // 5
    if 5925 <= freq <= 7125:                # 6 GHz (channel 1 is 5955 MHz)
        ch = (freq - 5950) // 5
        return ch if ch >= 1 else None      # 5925–5954 is below channel 1
    return None


def band_of(freq):
    if freq is None:
        return None
    if freq < 2500:
        return "2.4"
    if freq < 5925:
        return "5"
    return "6"


_RSN_OUI = b"\x00\x0f\xac"


def _rsn_akms(v):
    """the AKM suite type numbers in an RSN element body"""
    try:
        off = 2 + 4                         # version, group cipher suite
        pc = struct.unpack_from("<H", v, off)[0]
        off += 2 + 4 * pc                   # pairwise suites
        ac = struct.unpack_from("<H", v, off)[0]
        off += 2
        akms = set()
        for _ in range(ac):
            if v[off:off + 3] == _RSN_OUI:
                akms.add(v[off + 3])
            off += 4
        return akms
    except (struct.error, IndexError):
        return set()


def security(ie_list, privacy):
    """the security an AP advertises, from its elements and the privacy bit:
    open | wep | wpa | wpa2 | wpa3 (SAE wins, so a transition BSS reads wpa3)."""
    rsn, wpa = None, False
    for eid, v in ie_list:
        if eid == 48:
            rsn = v
        elif eid == 221 and v[:4] == b"\x00\x50\xf2\x01":
            wpa = True
    if rsn is not None:
        return "wpa3" if 8 in _rsn_akms(rsn) else "wpa2"
    if wpa:
        return "wpa"
    return "wep" if privacy else "open"


# AKM suite type numbers (the 00-0F-AC:x after the cipher OUIs), grouped
_AKM_PSK = {2, 4, 6}                 # PSK, FT-PSK, PSK-SHA256
_AKM_SAE = {8, 9, 24, 25}            # SAE, FT-SAE, SAE-EXT-KEY, FT-SAE-EXT-KEY
_AKM_ENT = {1, 3, 5, 11, 12, 13}     # 802.1X and its FT / SHA / SuiteB variants
_AKM_OWE = {18}
_AKM_NAMES = {1: "802.1X", 2: "PSK", 3: "FT-802.1X", 4: "FT-PSK",
              5: "802.1X-SHA256", 6: "PSK-SHA256", 8: "SAE", 9: "FT-SAE",
              11: "802.1X-SuiteB", 12: "802.1X-SuiteB-192", 13: "FT-802.1X-384",
              18: "OWE", 24: "SAE-EXT-KEY", 25: "FT-SAE-EXT-KEY"}

RSN_MFP_REQUIRED = 0x0040            # RSN capabilities: MFPR (bit 6)
RSN_MFP_CAPABLE = 0x0080             # MFPC (bit 7)


def _rsn_fields(v):
    """an RSN element body as (akms set, capabilities int or None), skipping the
    pairwise suite list to reach the AKM list and then the capabilities."""
    try:
        off = 2 + 4                      # version + group cipher suite
        pc = struct.unpack_from("<H", v, off)[0]
        off += 2 + 4 * pc                # pairwise suite count + suites
        ac = struct.unpack_from("<H", v, off)[0]
        off += 2
        akms = set()
        for _ in range(ac):
            if v[off:off + 3] == _RSN_OUI:
                akms.add(v[off + 3])
            off += 4
        caps = struct.unpack_from("<H", v, off)[0] if off + 2 <= len(v) else None
        return akms, caps
    except (struct.error, IndexError):
        return set(), None


def rsn_info(ie_list):
    """the detailed security an AP advertises, for the WPA3 transition-mode
    downgrade test: the AKM suites, whether management-frame protection is
    capable/required, a precise suite label, and the `transition` / `downgradable`
    findings. A BSS that advertises **both** a PSK AKM and an SAE AKM is in WPA3
    transition mode — a WPA2-only twin can lure a WPA3-capable client down to the
    crackable 4-way handshake — so `downgradable` is true. Absent an RSN element
    it reports the WPA/none fallback with no AKM detail. Pure."""
    rsn = None
    wpa = False
    for eid, v in ie_list:
        if eid == 48:
            rsn = v
        elif eid == 221 and v[:4] == b"\x00\x50\xf2\x01":
            wpa = True
    if rsn is None:
        return {"present": False, "akms": [], "akm_names": [],
                "mfp_capable": False, "mfp_required": False,
                "suite": "wpa" if wpa else None,
                "transition": False, "downgradable": False}
    akms, caps = _rsn_fields(rsn)
    psk, sae = bool(akms & _AKM_PSK), bool(akms & _AKM_SAE)
    ent, owe = bool(akms & _AKM_ENT), bool(akms & _AKM_OWE)
    mfpc = bool(caps is not None and caps & RSN_MFP_CAPABLE)
    mfpr = bool(caps is not None and caps & RSN_MFP_REQUIRED)
    transition = psk and sae             # WPA2-PSK + WPA3-SAE in one BSS
    if psk and sae:
        suite = "wpa3-transition"
    elif sae:
        suite = "wpa3-sae"
    elif owe:
        suite = "owe"
    elif ent:
        suite = "wpa3-enterprise" if mfpr else "wpa2-enterprise"
    elif psk:
        suite = "wpa2"
    else:
        suite = "rsn"
    return {"present": True, "akms": sorted(akms),
            "akm_names": [_AKM_NAMES.get(a, f"akm-{a}") for a in sorted(akms)],
            "mfp_capable": mfpc, "mfp_required": mfpr, "suite": suite,
            "transition": transition, "downgradable": transition}


# the WPS (0x1011) device name and primary device type (0x1054), and the
# Wi-Fi Direct equivalents, that a client leaks in a probe or association
def _wps_attrs(v):
    i = 0
    while i + 4 <= len(v):
        t, n = struct.unpack_from(">HH", v, i)
        yield t, v[i + 4:i + 4 + n]
        i += 4 + n


def device_of(body):
    """(name, (category, subcategory)) from WPS / Wi-Fi Direct elements, or
    (None, None)"""
    name = kind = None
    for eid, v in ies(body):
        if eid != 221 or len(v) < 4:
            continue
        if v[:4] == b"\x00\x50\xf2\x04":                # WPS
            for t, a in _wps_attrs(v[4:]):
                if t == 0x1011:
                    name = a.decode(errors="replace")
                elif t == 0x1054 and len(a) == 8:
                    kind = struct.unpack(">H4xH", a)
        elif v[:4] == b"\x50\x6f\x9a\x09":              # Wi-Fi Direct
            p = v[4:]
            while len(p) >= 3:
                t = p[0]
                n = struct.unpack_from("<H", p, 1)[0]
                a = p[3:3 + n]
                if t == 13 and len(a) >= 17:
                    kind = struct.unpack(">H4xH", a[8:16])
                    for k, s in _wps_attrs(a[17 + 8 * a[16]:]):
                        if k == 0x1011:
                            name = s.decode(errors="replace")
                p = p[3 + n:]
    return name, kind


class Frame:
    """one parsed 802.11 frame; `ok` is false for a short or malformed one"""
    __slots__ = (
        "ok", "error", "signal", "freq", "phy", "channel", "band",
        "type", "subtype", "name", "category",
        "to_ds", "from_ds", "more_frag", "retry", "protected",
        "addr1", "addr2", "addr3", "bssid", "transmitter", "receiver",
        "ssid", "security", "rsn", "dev_name", "dev_type", "raw")

    def __init__(self):
        for s in self.__slots__:
            setattr(self, s, None)
        self.ok = False

    def __repr__(self):
        return (f"<Frame {self.name} {self.transmitter}->{self.receiver} "
                f"bssid={self.bssid} ssid={self.ssid!r} ok={self.ok}>")


def _bssid(typ, to_ds, from_ds, a1, a2, a3):
    """the BSSID for a frame, by type and the to/from-DS flags"""
    if typ == MGMT:
        return a3
    if typ == DATA:
        if not to_ds and not from_ds:
            return a3                       # IBSS / ad-hoc
        if to_ds and not from_ds:
            return a1                       # station -> AP
        if from_ds and not to_ds:
            return a2                       # AP -> station
        return None                         # WDS (4-address): ambiguous
    return a1                               # control: the receiver, best effort


def parse(buf):
    """parse one radiotap + 802.11 frame from @buf into a `Frame`."""
    f = Frame()
    rt = parse_radiotap(buf)
    if rt is None:
        f.error = "no radiotap"
        return f
    f.signal, f.freq, f.phy = rt.signal, rt.freq, rt.phy
    f.channel = freq_to_channel(rt.freq)
    f.band = band_of(rt.freq)
    body = buf[rt.length:]
    if rt.has_fcs and len(body) >= 4:
        body = body[:-4]
    if rt.bad_fcs:
        f.error = "bad fcs"
        return f
    if len(body) < 10:
        f.error = "runt"
        return f
    f.raw = body                            # the 802.11 frame (FCS stripped)

    fc0, flags = body[0], body[1]
    f.type = (fc0 >> 2) & 3
    f.subtype = (fc0 >> 4) & 0x0f
    f.to_ds = bool(flags & 0x01)
    f.from_ds = bool(flags & 0x02)
    f.more_frag = bool(flags & 0x04)
    f.retry = bool(flags & 0x08)
    f.protected = bool(flags & 0x40)
    table = {MGMT: _MGMT, CTRL: _CTRL, DATA: _DATA}.get(f.type)
    if table is None:                   # type 3 = extension (802.11ad/ah), or a
        f.error = "unsupported frame type"   # corrupt FC byte on a noisy channel:
        return f                        # do not decode, and never raise — a
        # monitor hears reserved types and garbage, and the contract above is
        # that such a frame yields ok=False, not an exception that kills recon.
    f.category = {MGMT: "mgmt", CTRL: "ctrl", DATA: "data"}[f.type]
    f.name = table.get(f.subtype, f"{f.category}-{f.subtype}")

    f.addr1 = mac(body[4:10])
    if f.type == CTRL:                       # most control frames: addr1 only
        if len(body) >= 16 and f.subtype in (8, 9, 10, 11):
            f.addr2 = mac(body[10:16])
            f.transmitter = f.addr2
        f.receiver = f.addr1
        f.bssid = _bssid(f.type, f.to_ds, f.from_ds, f.addr1, f.addr2, None)
        f.ok = True
        return f
    if len(body) < 24:
        f.error = "short header"
        return f
    f.addr2 = mac(body[10:16])
    f.addr3 = mac(body[16:22])
    f.receiver, f.transmitter = f.addr1, f.addr2
    f.bssid = _bssid(f.type, f.to_ds, f.from_ds, f.addr1, f.addr2, f.addr3)
    f.ok = True

    if f.type == MGMT:
        _parse_mgmt(f, body)
    return f


def _parse_mgmt(f, body):
    """pull SSID / channel / security / device name out of a management frame"""
    if f.subtype in (8, 5):                  # beacon, probe-resp: 12 fixed bytes
        if len(body) < 36:
            return
        cap = struct.unpack_from("<H", body, 34)[0]
        ie = list(ies(body[36:]))
        f.ssid = _ssid(ie)
        f.security = security(ie, bool(cap & 0x0010))
        f.rsn = rsn_info(ie)
        f.channel = _channel(ie, f.channel)
        f.dev_name, f.dev_type = device_of(body[36:])
    elif f.subtype == 4:                     # probe-req: elements at 24
        ie = list(ies(body[24:]))
        f.ssid = _ssid(ie)                   # the probed SSID (empty = wildcard)
        f.dev_name, f.dev_type = device_of(body[24:])
    elif f.subtype in (0, 2):                # (re)assoc-req: 4/6 fixed bytes
        off = 24 + (6 if f.subtype == 2 else 4)
        if len(body) >= off:
            ie = list(ies(body[off:]))
            f.ssid = _ssid(ie)
            f.dev_name, f.dev_type = device_of(body[off:])


def _ssid(ie_list):
    for eid, v in ie_list:
        if eid == 0:
            return v.decode(errors="replace")
    return None


def _channel(ie_list, fallback):
    for eid, v in ie_list:
        if eid == 3 and len(v) >= 1:         # DS parameter set
            return v[0]
    for eid, v in ie_list:
        if eid == 61 and len(v) >= 1:        # HT operation: primary channel
            return v[0]
    return fallback
