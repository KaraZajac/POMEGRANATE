#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for handshake / PMKID capture (no emulator).

    tests/capture_unit.py

Builds synthetic EAPOL-Key frames and checks the capture pipeline end to end
minus the radio: the EAPOL parser (message number, nonce, MIC, the RSN PMKID),
the hashcat 22000 lines (PMKID and handshake), and the collector that pairs
message 1's ANonce with message 2's MIC, learns the ESSID from a beacon, and
de-duplicates. The frame builders here are reused by the on-device injector in
tests/capture_check.py. Pure, standard library, under a second.
"""
import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import capture, dot11                 # noqa: E402

AP = "02:ca:fe:00:00:01"
STA = "06:4f:4d:00:00:02"
SSID = "CaptureTest"
ANONCE = bytes(range(0, 32))
SNONCE = bytes(range(32, 64))
MIC = bytes.fromhex("11" * 16)
PMKID = bytes.fromhex("ab" * 16)
RT = b"\x00\x00\x08\x00\x00\x00\x00\x00"                # radiotap, no fields


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


def _m(s):
    return bytes(int(x, 16) for x in s.split(":"))


def eapol_key(key_info, nonce=b"\x00" * 32, mic=b"\x00" * 16, key_data=b""):
    k = (struct.pack(">BHH", 2, key_info, 16) + b"\x00" * 8 + nonce +
         b"\x00" * 16 + b"\x00" * 8 + b"\x00" * 8 + mic +
         struct.pack(">H", len(key_data)) + key_data)
    return bytes([2, 3]) + struct.pack(">H", len(k)) + k           # 802.1X


def data_frame(ap, sta, payload, from_ds):
    flags = 0x02 if from_ds else 0x01
    fc = 0x08 | (flags << 8)
    a1, a2 = (_m(sta), _m(ap)) if from_ds else (_m(ap), _m(sta))
    hdr = struct.pack("<HH", fc, 0) + a1 + a2 + _m(ap) + b"\x00\x00"
    return hdr + capture._LLC_EAPOL + payload


def m1(pmkid=PMKID):
    kd = (b"\xdd\x14" + b"\x00\x0f\xac\x04" + pmkid) if pmkid else b""
    return data_frame(AP, STA, eapol_key(0x008a, nonce=ANONCE, key_data=kd),
                      from_ds=True)


def m2():
    return data_frame(AP, STA, eapol_key(0x010a, nonce=SNONCE, mic=MIC),
                      from_ds=False)


def beacon(ssid=SSID, bssid=AP):
    hdr = struct.pack("<HH", 0x0080, 0) + b"\xff" * 6 + _m(bssid) + _m(bssid) + \
        b"\x00\x00"
    body = struct.pack("<Q", 0) + struct.pack("<H", 100) + \
        struct.pack("<H", 0x0011) + bytes([0, len(ssid)]) + ssid.encode()
    return hdr + body


def main():
    c = Checks()

    # 1. the EAPOL parser: message 1 (ANonce, PMKID in key data)
    k1 = capture.parse_key(capture.eapol_payload(dot11.parse(RT + m1())))
    c("message 1 parses: msg 1, the ANonce, and the PMKID is extracted",
      k1 and k1["msg"] == 1 and k1["nonce"] == ANONCE and
      capture.pmkid_of(k1["key_data"]) == PMKID, k1)

    # 2. message 2 (MIC), and a zero PMKID is not a PMKID
    k2 = capture.parse_key(capture.eapol_payload(dot11.parse(RT + m2())))
    nopmkid = capture.pmkid_of(b"\xdd\x14\x00\x0f\xac\x04" + b"\x00" * 16)
    c("message 2 parses: msg 2 and the MIC; an all-zero PMKID is ignored",
      k2 and k2["msg"] == 2 and k2["mic"] == MIC and nopmkid is None, (k2,
                                                                       nopmkid))

    # 3. message classification covers 1-4
    msgs = [capture.parse_key(capture.eapol_payload(
        dot11.parse(RT + data_frame(AP, STA, eapol_key(ki), fd))))["msg"]
        for ki, fd in ((0x008a, True), (0x010a, False), (0x13ca, True),
                       (0x030a, False))]
    c("key-info maps to messages 1,2,3,4", msgs == [1, 2, 3, 4], msgs)

    # 4. the 22000 lines
    pl = capture.line_pmkid(PMKID, AP, STA, SSID)
    hl = capture.line_handshake(MIC, AP, STA, SSID, ANONCE, b"\x01\x02")
    c("the PMKID 22000 line is well-formed",
      pl == f"WPA*01*{PMKID.hex()}*02cafe000001*064f4d000002*"
      f"{SSID.encode().hex()}***", pl)
    c("the handshake 22000 line is well-formed (type 02, MIC, ANonce, EAPOL)",
      hl.startswith(f"WPA*02*{MIC.hex()}*02cafe000001*064f4d000002*"
                    f"{SSID.encode().hex()}*{ANONCE.hex()}*0102*00"), hl)

    # 5. the collector: a beacon teaches the ESSID, M1 yields a PMKID capture
    col = capture.Collector()
    col.feed(dot11.parse(RT + beacon()))
    col.feed(dot11.parse(RT + m1()))
    pmkids = [x for x in col.captures if x["kind"] == "pmkid"]
    c("the collector captures a PMKID from message 1, with the ESSID",
      len(pmkids) == 1 and pmkids[0]["essid"] == SSID and
      pmkids[0]["ap"] == AP and pmkids[0]["sta"] == STA and
      PMKID.hex() in pmkids[0]["line"], col.captures)

    # 6. M1 + M2 together yield a handshake capture
    col.feed(dot11.parse(RT + m2()))
    hs = [x for x in col.captures if x["kind"] == "handshake"]
    c("M1 + M2 yield a handshake capture (ANonce + MIC + ESSID)",
      len(hs) == 1 and ANONCE.hex() in hs[0]["line"] and
      MIC.hex() in hs[0]["line"] and hs[0]["essid"] == SSID, hs)

    # 6b. the handshake line's EAPOL field (field 8) MUST carry a zeroed Key-MIC.
    #     hashcat recomputes the MIC as HMAC(KCK, EAPOL-with-MIC-zeroed) and does
    #     NOT zero it itself, so a non-zeroed EAPOL is uncrackable even with the
    #     right password. The real MIC still rides in its own field (field 3).
    f8 = hs[0]["line"].split("*")
    eapol_field = bytes.fromhex(f8[7])
    c("the handshake EAPOL field has its 16-byte Key-MIC zeroed (crackable)",
      len(eapol_field) >= 97 and eapol_field[81:97] == b"\x00" * 16,
      eapol_field[81:97].hex())
    c("the real MIC still rides in the 22000 MIC field (field 3)",
      f8[2] == MIC.hex(), f8[2])
    # the M2 frame as captured did carry a non-zero MIC: zero_mic must have acted
    c("zero_mic zeroes the MIC in place and leaves the rest",
      capture.zero_mic(b"\xAA" * 120)[81:97] == b"\x00" * 16 and
      capture.zero_mic(b"\xAA" * 120)[:81] == b"\xAA" * 81 and
      capture.zero_mic(b"\xAA" * 120)[97:] == b"\xAA" * 23, "zero_mic")

    # 7. de-duplication: feeding the same frames again adds nothing
    n = len(col.captures)
    for _ in range(3):
        col.feed(dot11.parse(RT + m1()))
        col.feed(dot11.parse(RT + m2()))
    c("captures de-duplicate by content hash", len(col.captures) == n,
      len(col.captures))

    # 8. the hash is the SHA-256 of the line
    import hashlib
    c("each capture's hash is the SHA-256 of its 22000 line",
      all(cap["hash"] == hashlib.sha256(cap["line"].encode()).hexdigest()
          for cap in col.captures))

    # 9. a non-EAPOL frame yields no payload
    c("a data frame that is not EAPOL yields no payload",
      capture.eapol_payload(dot11.parse(RT + struct.pack("<HH", 0x0108, 0) +
                                        b"\x11" * 18 + b"\x00\x00")) is None and
      capture.eapol_payload(dot11.parse(RT + beacon())) is None)

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
