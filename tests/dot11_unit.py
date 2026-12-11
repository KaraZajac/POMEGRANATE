#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the 802.11 / radiotap parser (no emulator).

    tests/dot11_unit.py

Builds synthetic radiotap + 802.11 frames and checks the parser reads them: the
beacon's SSID, channel, security (open/WEP/WPA2/WPA3) and signal; a probe
request's wildcard SSID and the device name a client leaks; the BSSID resolved
from the to/from-DS flags of a data frame; a stripped FCS and a bad-FCS frame;
and that a short or non-radiotap buffer fails closed rather than raising. Pure,
standard library only, well under a second.
"""
import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import dot11                          # noqa: E402


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


def rt(freq=2437, signal=-42, flags=0):
    """a radiotap header carrying flags(bit1), channel(bit3), signal(bit5)"""
    present = (1 << 1) | (1 << 3) | (1 << 5)
    hdr = struct.pack("<BBHI", 0, 0, 15, present)
    body = struct.pack("<B", flags) + b"\x00" + struct.pack("<HH", freq, 0) + \
        struct.pack("<b", signal)
    return hdr + body


def mh(fc, a1, a2, a3, seq=0):
    return struct.pack("<HH", fc, 0) + a1 + a2 + a3 + \
        struct.pack("<H", (seq & 0xfff) << 4)


BC = b"\xff" * 6
AP = b"\x02\x0c\xe7\x46\x4f\xa0"
CLIENT = b"\x06\x4f\x4d\x00\x00\x01"
RATES = bytes([1, 8, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x18, 0x30, 0x48])


def rsn(akm):
    body = (b"\x01\x00" + b"\x00\x0f\xac\x04" + b"\x01\x00" +
            b"\x00\x0f\xac\x04" + b"\x01\x00" + b"\x00\x0f\xac" +
            bytes([akm]) + b"\x00\x00")
    return bytes([48, len(body)]) + body


def beacon(ssid, channel=6, cap=0x0001, extra=b""):
    body = mh(0x0080, BC, AP, AP) + struct.pack("<Q", 0) + \
        struct.pack("<H", 100) + struct.pack("<H", cap)
    body += bytes([0, len(ssid)]) + ssid.encode() + RATES + \
        bytes([3, 1, channel]) + extra
    return body


def probe_req(ssid=b"", name=None):
    body = mh(0x0040, BC, CLIENT, BC) + bytes([0, len(ssid)]) + ssid + RATES
    if name:
        wps = b"\x00\x50\xf2\x04" + struct.pack(">HH", 0x1011,
                                                len(name)) + name
        body += bytes([221, len(wps)]) + wps
    return body


def main():
    c = Checks()

    # 1. an open beacon: kind, BSSID, SSID, channel, signal, band, security
    f = dot11.parse(rt() + beacon("FlipperOneEmu"))
    c("an open beacon: kind, BSSID, SSID, channel, signal, band, security",
      f.ok and f.name == "beacon" and f.bssid == "02:0c:e7:46:4f:a0" and
      f.ssid == "FlipperOneEmu" and f.channel == 6 and f.signal == -42 and
      f.band == "2.4" and f.security == "open", repr(f))

    # 2. WPA2 (RSN with PSK) and WPA3 (RSN with SAE), and WEP (privacy only)
    wpa2 = dot11.parse(rt() + beacon("w2", cap=0x0011, extra=rsn(2)))
    wpa3 = dot11.parse(rt() + beacon("w3", cap=0x0011, extra=rsn(8)))
    wep = dot11.parse(rt() + beacon("we", cap=0x0011))
    c("security reads from the elements: WPA2 (PSK), WPA3 (SAE), WEP (privacy)",
      wpa2.security == "wpa2" and wpa3.security == "wpa3" and
      wep.security == "wep", (wpa2.security, wpa3.security, wep.security))

    # 3. a 5 GHz beacon with no DS element: channel from the radiotap frequency
    g5 = dot11.parse(rt(freq=5180) + beacon("5g", channel=36))
    c("a 5 GHz beacon: band and channel (36 on 5180 MHz)",
      g5.band == "5" and g5.channel == 36, repr(g5))

    # 4. a probe request: wildcard SSID, the client is the transmitter
    p = dot11.parse(rt() + probe_req())
    c("a probe request: name, wildcard SSID, the client as transmitter",
      p.ok and p.name == "probe-req" and p.ssid == "" and
      p.transmitter == "06:4f:4d:00:00:01", repr(p))

    # 5. the device name a client leaks in its WPS element
    pn = dot11.parse(rt() + probe_req(name=b"Phone"))
    c("a client's WPS device name is read from the probe",
      pn.dev_name == "Phone", repr(pn))

    # 6. a data frame to the AP: BSSID is addr1 (to-DS)
    d_to = dot11.parse(rt() + mh(0x0108, AP, CLIENT, AP) + b"\x00\x00")
    c("data to the AP (to-DS): BSSID is addr1, client is transmitter",
      d_to.ok and d_to.category == "data" and d_to.to_ds and
      d_to.bssid == "02:0c:e7:46:4f:a0" and
      d_to.transmitter == "06:4f:4d:00:00:01", repr(d_to))

    # 7. a data frame from the AP: BSSID is addr2 (from-DS)
    d_from = dot11.parse(rt() + mh(0x0208, CLIENT, AP, CLIENT) + b"\x00\x00")
    c("data from the AP (from-DS): BSSID is addr2",
      d_from.from_ds and d_from.bssid == "02:0c:e7:46:4f:a0", repr(d_from))

    # 8. a deauthentication is named
    de = dot11.parse(rt() + mh(0x00c0, BC, AP, AP) + struct.pack("<H", 7))
    c("a deauthentication is named", de.ok and de.name == "deauth", repr(de))

    # 9. a trailing FCS is stripped when radiotap flags say it is present
    with_fcs = rt(flags=dot11._RT_FLAG_FCS) + beacon("fcs") + b"\xde\xad\xbe\xef"
    ff = dot11.parse(with_fcs)
    c("a trailing FCS is stripped (SSID still parses)",
      ff.ok and ff.ssid == "fcs", repr(ff))

    # 10. a bad-FCS frame is dropped
    bad = dot11.parse(rt(flags=dot11._RT_FLAG_BADFCS) + beacon("bad"))
    c("a frame flagged bad-FCS fails closed", not bad.ok and
      bad.error == "bad fcs", repr(bad))

    # 11. a non-radiotap / short buffer fails closed, does not raise
    c("a non-radiotap buffer fails closed",
      dot11.parse(b"\x01\x02\x03").ok is False)
    c("a runt frame (radiotap but no 802.11) fails closed",
      dot11.parse(rt()).ok is False)

    # 11b. an extension (type 3) frame, or a corrupt FC byte, fails closed and
    #      does NOT raise — a KeyError here would propagate out of sniff.frames()
    #      and kill the recon thread, silently blinding apwatch/deauthwatch.
    ext = dot11.parse(rt() + mh(0x000c, BC, CLIENT, AP))   # fc0=0x0c -> type 3
    c("an extension/reserved frame type fails closed (no raise)",
      ext.ok is False and ext.error == "unsupported frame type", repr(ext))
    # every FC byte must be parseable without raising (all 256 type/subtype bits)
    try:
        raised = next((b for b in range(256)
                       if dot11.parse(rt() + mh(b, BC, CLIENT, AP)) is None), -1)
        swept_ok = raised == -1
    except Exception as ex:                              # noqa: BLE001 (the test)
        swept_ok = False
        raised = repr(ex)
    c("no first-FC-byte value raises in parse()", swept_ok, raised)

    # 12. frequency / band helpers
    c("freq_to_channel: 2.4, 5 and 6 GHz",
      dot11.freq_to_channel(2412) == 1 and dot11.freq_to_channel(2437) == 6 and
      dot11.freq_to_channel(5180) == 36 and dot11.freq_to_channel(5955) == 1,
      (dot11.freq_to_channel(5955),))
    c("freq_to_channel: a 6 GHz freq below channel 1 is None, never negative",
      dot11.freq_to_channel(5925) is None and dot11.freq_to_channel(5950) is None
      and dot11.freq_to_channel(5955) == 1,
      (dot11.freq_to_channel(5925), dot11.freq_to_channel(5950)))

    # 13. ies() stops cleanly on a truncated element (no raise, no overrun)
    c("ies() stops cleanly on a truncated element",
      list(dot11.ies(bytes([0, 3, 65, 66]))) == [] or
      list(dot11.ies(bytes([0, 2, 65, 66, 9, 50]))) == [(0, b"AB")],
      list(dot11.ies(bytes([0, 2, 65, 66, 9, 50]))))

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
