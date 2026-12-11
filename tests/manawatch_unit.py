#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the blue Karma/MANA-responder detector.

    tests/manawatch_unit.py

Checks manadetect.analyze (the pure heuristic) and the manawatch module's sweep /
alert logic, driven by a fake core so no radio or thread is needed:
 - the emulator's real four-network air (one SSID per BSSID) yields no finding —
   the detector must not cry wolf on genuine access points;
 - one OUI backing >= threshold distinct SSIDs is flagged: high when its BSSIDs
   are locally-administered (a software responder), medium for a vendor OUI;
 - below the threshold raises nothing; a hidden SSID is not grouped;
 - the red mana module's own output (bssid_for over a pool) is caught high;
 - a sweep records findings and logs each new one once (de-duped) as an alert.
Pure, standard library, under a second.
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import mana, manadetect, manawatch       # noqa: E402
from pomegranate.module import ModuleError                # noqa: E402


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


def ap(bssid, ssid):
    return {"bssid": bssid, "ssid": ssid}


AIR = [                                                    # genuine, distinct
    ap("02:0c:e7:46:4f:a0", "FlipperOneEmu"),
    ap("02:0c:e7:46:4f:a1", "FlipperOneEmu-WPA2"),
    ap("02:0c:e7:46:4f:a2", "FlipperOneEmu-5G"),
    ap("02:0c:e7:46:4f:a3", "FlipperOneEmu-WPA3"),
]


class FakeCore:
    def __init__(self, aps):
        self._aps = aps
        self.events = []

    def recon_picture(self):
        return None if self._aps is None else {"access_points": self._aps,
                                               "stations": []}

    def log_event(self, **fields):
        self.events.append(fields)


def main():
    c = Checks()

    # 1. the real air (four distinct SSIDs, one each per BSSID) raises nothing,
    #    even though the BSSIDs are locally-administered (02:) — a genuine air is
    #    not a MANA responder just because it uses software MACs
    c("the emulator's real four-network air yields no finding",
      manadetect.analyze(AIR) == [], manadetect.analyze(AIR))

    # 2. one locally-administered OUI beaconing 5 distinct SSIDs -> high
    laa = [ap(mana.bssid_for(s), s)
           for s in ("Home", "Cafe", "Airport", "Hotel", "Office")]
    f = manadetect.analyze(laa)
    c("one LAA OUI with 5 distinct SSIDs is one high 'mana-responder'",
      len(f) == 1 and f[0]["kind"] == "mana-responder"
      and f[0]["severity"] == "high" and f[0]["count"] == 5
      and f[0]["oui"] == mana.BASE_OUI, f)

    # 3. a vendor OUI with 5 distinct SSIDs is medium (could be a legit WLAN).
    #    3c:5a:b4 is globally-administered (the 0x02 bit of 0x3c is clear), as a
    #    real vendor OUI is — unlike a software responder's locally-administered MAC
    vendor = [ap(f"3c:5a:b4:00:00:0{i}", s) for i, s in
              enumerate(("eduroam", "Guest", "Staff", "IoT", "Voice"), 1)]
    fv = manadetect.analyze(vendor)
    c("a vendor OUI with 5 SSIDs is medium (possibly a legit multi-SSID WLAN)",
      len(fv) == 1 and fv[0]["severity"] == "medium" and fv[0]["count"] == 5, fv)

    # 4. below the threshold raises nothing; a hidden SSID is not grouped
    few = [ap(mana.bssid_for(s), s) for s in ("A", "B", "C", "D")]
    few.append(ap(mana.bssid_for("E"), ""))     # a hidden SSID: not counted
    c("four distinct SSIDs (below threshold 5) raise nothing",
      manadetect.analyze(few) == [], manadetect.analyze(few))
    c("the threshold is configurable (4 flagged at threshold=4)",
      len(manadetect.analyze(few, threshold=4)) == 1)

    # 5. high sorts before medium
    mixed = manadetect.analyze(laa + vendor)
    c("findings sort most-severe first (high before medium)",
      [x["severity"] for x in mixed] == ["high", "medium"], mixed)

    # 6. the module sweep records findings and logs each new one once as an alert
    core = FakeCore(laa)
    w = manawatch.ManaWatch(core)
    w._sweep()
    w._sweep()                                  # a second sweep: no new alert
    c("a sweep records the finding and logs it once as an alert",
      len(w.findings()) == 1 and len(w.alerts()) == 1
      and sum(e["event"] == "manawatch.alert" for e in core.events) == 1,
      (w.findings(), core.events))
    c("manawatch describes itself: blue, owns no radio, transmits nothing",
      w.describe()["side"] == "blue" and w.describe()["transmits"] is False
      and w.describe()["interfaces"] == [])

    # 7. configure validation
    bad = 0
    for kw in ({"interval": 0}, {"threshold": 1}):
        try:
            manawatch.ManaWatch(FakeCore([])).configure(**kw)
        except ModuleError:
            bad += 1
    c("configure rejects a non-positive interval and a threshold < 2", bad == 2)

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
