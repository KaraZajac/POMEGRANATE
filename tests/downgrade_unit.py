#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the WPA3 transition-mode downgrade analysis.

    tests/downgrade_unit.py

Checks the detailed RSN / AKM analyzer (dot11.rsn_info) the downgrade test rests
on: the exact RSN elements the emulator's WPA2 and WPA3 access points emit (PSK
vs SAE, and WPA3's required management-frame protection), a crafted
transition-mode element (PSK + SAE in one BSS -> downgrade-susceptible), OWE and
enterprise, and the absence of an RSN element. Then the full path — a beacon
parsed by dot11 and folded into recon's picture carries the suite, the AKMs, the
MFP state and the transition finding, and only a transition BSS is downgradable.
Pure, standard library, under a second.
"""
import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import dot11, recon                     # noqa: E402

# the emulator's own RSN elements (mt7921.c rsn_ie / rsn3_ie), as IE value bytes
WPA2 = bytes([1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4,
              1, 0, 0, 0x0f, 0xac, 2, 0, 0])
WPA3 = bytes([1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4,
              1, 0, 0, 0x0f, 0xac, 8, 0xc0, 0, 0, 0, 0, 0x0f, 0xac, 6])
# a WPA3 transition BSS: both PSK and SAE AKMs, MFP capable but not required
TRANS = bytes([1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 2, 0,
               0, 0x0f, 0xac, 2, 0, 0x0f, 0xac, 8, 0x80, 0])
OWE = bytes([1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4,
             1, 0, 0, 0x0f, 0xac, 18, 0, 0])
ENT = bytes([1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4,
             1, 0, 0, 0x0f, 0xac, 1, 0, 0])
RT = b"\x00\x00\x08\x00\x00\x00\x00\x00"                 # radiotap, no fields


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


def info(value):
    return dot11.rsn_info([(48, value)])


def beacon(ssid, bssid, rsn_value):
    hdr = (struct.pack("<HH", 0x0080, 0) + b"\xff" * 6 + _m(bssid) +
           _m(bssid) + b"\x00\x00")
    body = (struct.pack("<Q", 0) + struct.pack("<H", 100) +
            struct.pack("<H", 0x0011) + bytes([0, len(ssid)]) + ssid.encode() +
            bytes([3, 1, 6]))                            # DS parameter: ch 6
    if rsn_value is not None:
        body += bytes([48, len(rsn_value)]) + rsn_value
    return RT + hdr + body


def main():
    c = Checks()

    # 1. the emulator's WPA2 element: PSK, no MFP, not transition
    w2 = info(WPA2)
    c("the emulator's WPA2 RSN parses: PSK only, no MFP, not transition",
      w2["suite"] == "wpa2" and w2["akms"] == [2] and
      w2["akm_names"] == ["PSK"] and not w2["mfp_required"] and
      not w2["transition"] and not w2["downgradable"], w2)

    # 2. the emulator's WPA3 element: SAE, MFP required, not transition
    w3 = info(WPA3)
    c("the emulator's WPA3 RSN parses: SAE, MFP required, not transition",
      w3["suite"] == "wpa3-sae" and w3["akms"] == [8] and
      w3["akm_names"] == ["SAE"] and w3["mfp_required"] and
      w3["mfp_capable"] and not w3["transition"], w3)

    # 3. a transition-mode BSS (PSK + SAE) is downgrade-susceptible
    t = info(TRANS)
    c("a WPA2+WPA3 transition BSS is flagged downgrade-susceptible",
      t["suite"] == "wpa3-transition" and set(t["akms"]) == {2, 8} and
      t["transition"] is True and t["downgradable"] is True and
      t["mfp_capable"] and not t["mfp_required"], t)

    # 4. OWE and enterprise are classified, and are not transition
    owe, ent = info(OWE), info(ENT)
    c("OWE and WPA2-Enterprise are classified, neither is transition",
      owe["suite"] == "owe" and ent["suite"] == "wpa2-enterprise" and
      not owe["transition"] and not ent["transition"], (owe, ent))

    # 5. no RSN element -> not present, not downgradable
    none = dot11.rsn_info([(0, b"Net")])
    c("no RSN element -> not present, not downgradable",
      none["present"] is False and none["transition"] is False and
      none["suite"] is None, none)

    # 6. a transition beacon parsed by dot11 carries the RSN finding
    f = dot11.parse(beacon("CorpWiFi", "02:00:00:00:00:aa", TRANS))
    c("a transition beacon parsed by dot11 carries the RSN finding",
      f.ok and f.rsn and f.rsn["transition"] is True and
      f.rsn["suite"] == "wpa3-transition" and f.security == "wpa3", f.rsn)

    # 7. recon folds the RSN detail in; only the transition BSS is downgradable
    p = recon.Picture()
    p.update(dot11.parse(beacon("CorpWiFi", "02:00:00:00:00:aa", TRANS)))
    p.update(dot11.parse(beacon("HomeWPA2", "02:00:00:00:00:bb", WPA2)))
    p.update(dot11.parse(beacon("CorpSAE", "02:00:00:00:00:cc", WPA3)))
    by = {a["ssid"]: a for a in p.snapshot()["access_points"]}
    downgradable = [a for a in by.values() if a.get("transition")]
    c("recon carries suite/akm/mfp/transition; only the transition BSS is "
      "downgradable",
      by["CorpWiFi"]["transition"] is True and
      by["CorpWiFi"]["suite"] == "wpa3-transition" and
      by["CorpWiFi"]["akms"] == ["PSK", "SAE"] and
      by["HomeWPA2"]["transition"] is False and
      by["HomeWPA2"]["suite"] == "wpa2" and
      by["CorpSAE"]["suite"] == "wpa3-sae" and
      by["CorpSAE"]["mfp"] == "required" and
      len(downgradable) == 1 and downgradable[0]["ssid"] == "CorpWiFi",
      {k: (v["suite"], v["transition"], v.get("mfp")) for k, v in by.items()})

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
