#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The red/blue live-catch composition, on the host (no emulator boot).

    tests/redblue_unit.py

The flagship M5 loop is: a legitimate secured network on the air, an attacker
raising an OPEN twin of it, and the blue detector catching the twin. This checks
the two halves meet without a radio:
 - FlipperOneEmu's shared-air medium (scripts/wifi_air.py) can beacon a secured
   (WPA2) network, which POMEGRANATE's own 802.11 parser classifies as WPA2;
 - the medium's WPA2 beacon beside an OPEN twin of the same SSID — as recon
   would hear the two over the air — yields exactly one high `open-twin`
   finding;
 - a consistent pair (two WPA2 beacons of one SSID) is not that alarm.

The guest test (tests/redblue_check.py) then proves the frames actually cross
the air between two Flipper Ones. Standard library only; needs FlipperOneEmu
beside this repo (or $POMEGRANATE_EMU) for the medium's frame builder.
"""
import os
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from pomegranate import apdetect, dot11, recon         # noqa: E402

RT = b"\x00\x00\x08\x00\x00\x00\x00\x00"                # a bare radiotap header
MED = bytes.fromhex("020000504f4d")                     # the medium's BSSID
ROGUE = bytes.fromhex("000ce7464f02")                   # a Flipper chip MAC
SSID = "CorpNet"


def _emu_scripts():
    cands = []
    if os.environ.get("POMEGRANATE_EMU"):
        cands.append(pathlib.Path(os.environ["POMEGRANATE_EMU"]))
    cands += [REPO.parent / "FlipperOneEmu", REPO.parent / "FlipperEmu"]
    for c in cands:
        if (c / "scripts" / "wifi_air.py").exists():
            return c / "scripts"
    return None


def main():
    scripts = _emu_scripts()
    if scripts is None:
        print("note: FlipperOneEmu not found (set $POMEGRANATE_EMU); skipping")
        return 0
    sys.path.insert(0, str(scripts))
    import wifi_air                                      # the medium's builder

    def heard(bssid, ssid, security):
        """the medium's beacon, parsed as recon hears it off the monitor"""
        return dot11.parse(RT + wifi_air.beacon(bssid, ssid, 6, 1, security))

    def picture(*frames):
        p = recon.Picture()
        for f in frames:
            p.update(f)
        return p.snapshot()["access_points"]

    checks = []

    def c(name, cond, detail=""):
        checks.append((name, bool(cond), detail))

    # 1. the medium's open beacon is unchanged: open, no RSN
    f = heard(MED, SSID, "open")
    c("the medium's open beacon parses open (no RSN)",
      f.ok and f.security == "open" and not (f.rsn or {}).get("present"),
      f"security={f.security} rsn={f.rsn}")

    # 2. the medium's wpa2 beacon parses as WPA2 (privacy bit + RSN/PSK)
    f = heard(MED, SSID, "wpa2")
    c("the medium's wpa2 beacon parses as WPA2 (suite wpa2)",
      f.ok and f.security == "wpa2" and (f.rsn or {}).get("present") and
      f.rsn.get("suite") == "wpa2",
      f"security={f.security} rsn={f.rsn}")

    # 3. a legit WPA2 network + an OPEN twin of the same SSID -> one open-twin
    found = apdetect.analyze(picture(heard(MED, SSID, "wpa2"),
                                     heard(ROGUE, SSID, "open")))
    c("a WPA2 network beside an OPEN twin of its SSID is one high open-twin",
      len(found) == 1 and found[0]["kind"] == "open-twin" and
      found[0]["severity"] == "high" and found[0]["ssid"] == SSID and
      set(found[0]["bssids"]) == {"02:00:00:50:4f:4d", "00:0c:e7:46:4f:02"},
      f"found={found}")

    # 4. a consistent pair (two WPA2 beacons of one SSID) is not that alarm
    found = apdetect.analyze(picture(heard(MED, SSID, "wpa2"),
                                     heard(ROGUE, SSID, "wpa2")))
    c("two WPA2 beacons of one SSID are not an evil/open twin (nothing high)",
      all(x["severity"] != "high" for x in found) and
      all(x["kind"] != "open-twin" for x in found),
      f"found={found}")

    failed = [n for n, good, _ in checks if not good]
    for n, good, detail in checks:
        print(f"  {'ok ' if good else 'XX '}{n}"
              + (f"  [{detail}]" if not good else ""))
    print(f"{'PASS' if not failed else 'FAIL'}: {len(failed)} failed, "
          f"{len(checks)} checks")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
