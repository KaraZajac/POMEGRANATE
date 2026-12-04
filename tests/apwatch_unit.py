#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the blue evil-twin / rogue-AP detector.

    tests/apwatch_unit.py

Checks the heuristics (apdetect.analyze) the first blue module rests on, and the
module's own sweep / alert logic (apwatch.ApWatch) driven by a fake core so no
radio or thread is needed:
 - the emulator's real four-network air (distinct SSIDs) yields no finding — the
   detector must not cry wolf on genuine access points, including their `02:`
   locally-administered BSSIDs;
 - an OPEN twin of a secured network, and a WPA2/WPA3 suite-mismatched twin, are
   both flagged high; a duplicate SSID with consistent security is context;
 - a hidden SSID is never grouped; findings sort most-severe first;
 - a sweep records findings and logs each new one once (de-duped) as an alert.
Pure, standard library, under a second.
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import apdetect, apwatch                 # noqa: E402
from pomegranate.module import ModuleError                # noqa: E402


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


def ap(bssid, ssid, security, suite=None):
    return {"bssid": bssid, "ssid": ssid, "security": security, "suite": suite}


# the emulator's real synthetic air (recon_check.AIR), distinct SSIDs
AIR = [
    ap("02:0c:e7:46:4f:a0", "FlipperOneEmu", "open"),
    ap("02:0c:e7:46:4f:a1", "FlipperOneEmu-WPA2", "wpa2", "wpa2"),
    ap("02:0c:e7:46:4f:a2", "FlipperOneEmu-5G", "open"),
    ap("02:0c:e7:46:4f:a3", "FlipperOneEmu-WPA3", "wpa3", "wpa3-sae"),
]


class FakeCore:
    """the slice of the Daemon apwatch touches: a recon picture and a log"""

    def __init__(self, aps):
        self._aps = aps
        self.events = []

    def recon_picture(self):
        if self._aps is None:
            return None
        return {"access_points": self._aps, "stations": []}

    def log_event(self, **fields):
        self.events.append(fields)


def main():
    c = Checks()

    # 1. the real air (four distinct SSIDs) raises nothing — no false positives
    c("the emulator's real four-network air yields no finding",
      apdetect.analyze(AIR) == [], apdetect.analyze(AIR))

    # 2. an OPEN twin of a secured network is flagged high
    f = apdetect.analyze([
        ap("02:0c:e7:46:4f:a1", "FlipperOneEmu-WPA2", "wpa2", "wpa2"),
        ap("66:55:44:33:22:11", "FlipperOneEmu-WPA2", "open")])
    c("an open twin of a secured SSID is one high 'open-twin' finding",
      len(f) == 1 and f[0]["kind"] == "open-twin" and
      f[0]["severity"] == "high" and f[0]["ssid"] == "FlipperOneEmu-WPA2" and
      f[0]["bssids"] == ["02:0c:e7:46:4f:a1", "66:55:44:33:22:11"], f)

    # 3. a WPA2/WPA3 suite-mismatched twin (no open) is a high evil-twin
    f = apdetect.analyze([
        ap("aa:bb:cc:00:00:01", "Corp", "wpa2", "wpa2"),
        ap("aa:bb:cc:00:00:02", "Corp", "wpa3", "wpa3-sae")])
    c("a WPA2 vs WPA3-SAE twin is one high 'evil-twin' finding",
      len(f) == 1 and f[0]["kind"] == "evil-twin" and
      f[0]["severity"] == "high" and
      set(f[0]["suites"]) == {"wpa2", "wpa3-sae"}, f)

    # 4. a duplicate SSID with consistent security is context (info / low)
    same = apdetect.analyze([
        ap("02:0c:e7:00:00:01", "Home", "wpa2", "wpa2"),
        ap("02:0c:e7:00:00:02", "Home", "wpa2", "wpa2")])
    mixed = apdetect.analyze([
        ap("02:0c:e7:00:00:01", "Home", "wpa2", "wpa2"),
        ap("de:ad:be:00:00:02", "Home", "wpa2", "wpa2")])
    c("a consistent duplicate SSID is 'info'; one across vendors is 'low'",
      len(same) == 1 and same[0]["kind"] == "duplicate-ssid" and
      same[0]["severity"] == "info" and
      len(mixed) == 1 and mixed[0]["severity"] == "low", (same, mixed))

    # 5. a hidden (empty) SSID is never grouped
    c("hidden/empty SSIDs are not grouped into a twin",
      apdetect.analyze([ap("aa:bb:cc:00:00:01", None, "open"),
                        ap("aa:bb:cc:00:00:02", "", "open")]) == [], "")

    # 6. findings sort most-severe first
    mix = apdetect.analyze([
        ap("02:0c:e7:00:00:10", "Dup", "wpa2", "wpa2"),
        ap("02:0c:e7:00:00:11", "Dup", "wpa2", "wpa2"),
        ap("02:0c:e7:00:00:20", "Lure", "wpa2", "wpa2"),
        ap("66:00:00:00:00:21", "Lure", "open")])
    c("findings are sorted most-severe first (open-twin before duplicate)",
      len(mix) == 2 and mix[0]["kind"] == "open-twin" and
      mix[1]["kind"] == "duplicate-ssid", [x["kind"] for x in mix])

    # 7. the MAC helpers: the 02: air is locally administered; a vendor MAC is not
    c("mac_is_laa / oui read the BSSID correctly",
      apdetect.mac_is_laa("02:0c:e7:46:4f:a0") is True and
      apdetect.mac_is_laa("00:0c:e7:46:4f:a0") is False and
      apdetect.mac_is_laa("nonsense") is None and
      apdetect.oui("02:0c:e7:46:4f:a0") == "02:0c:e7" and
      apdetect.oui("bad") is None, "")

    # 8. a sweep records the finding and logs it once; a second does not repeat
    core = FakeCore([
        ap("02:0c:e7:46:4f:a1", "FlipperOneEmu-WPA2", "wpa2", "wpa2"),
        ap("66:55:44:33:22:11", "FlipperOneEmu-WPA2", "open")])
    g = apwatch.ApWatch(core)
    g._sweep()
    one = (len(g.findings()) == 1 and len(g.alerts()) == 1 and
           len(core.events) == 1 and core.events[0]["event"] == "apwatch.alert"
           and core.events[0]["kind"] == "open-twin")
    g._sweep()                                   # same picture: no new alert
    c("a sweep records the finding and alerts once; a repeat sweep de-dups",
      one and len(g.alerts()) == 1 and len(core.events) == 1 and
      g.status()["sweeps"] == 2 and g.status()["worst"] == "high",
      {"findings": g.findings(), "alerts": g.alerts(), "events": core.events})

    # 9. describe(): the first blue module — blue, no interface, transmits nothing
    d = apwatch.ApWatch(FakeCore([])).describe()
    c("apwatch describes itself: blue, no interface, transmits nothing",
      d["side"] == "blue" and d["interfaces"] == [] and
      d["transmits"] is False, d)

    # 10. start refuses when recon is not available to watch
    try:
        apwatch.ApWatch(FakeCore(None)).start()
        refused = False
    except ModuleError:
        refused = True
    c("apwatch refuses to start when recon is not available", refused, "")

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
