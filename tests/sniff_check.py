#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks the monitor capture and 802.11 parser on a running Flipper One.

    tests/sniff_check.py [--keep]

Boots FlipperOneEmu with its synthetic air (`run --wifi`), which beacons four
networks — two on 2.4 GHz (channel 6) and two on 5 GHz (channel 36) — puts the
MT7921 into monitor mode, and uses POMEGRANATE's own capture (pomegranate.sniff)
and parser (pomegranate.dot11) to read them off the air. It tunes the monitor to
channel 6 and then 36 and checks that each band's access points are heard and
parsed correctly: BSSID, SSID, channel, band, security (open / WPA2 / WPA3) and
a radiotap signal.

This is the foundation the recon survey is built on. Needs a Flipper OS build
(scripts/fetch_os.py). Standard library only; run the device checks one at a
time.
"""
import argparse
import json
import os
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import emu                                             # noqa: E402

# the synthetic air's four networks (confirmed on the air): bssid -> expected
AIR = {
    "02:0c:e7:46:4f:a0": ("FlipperOneEmu", 6, "2.4", "open"),
    "02:0c:e7:46:4f:a1": ("FlipperOneEmu-WPA2", 6, "2.4", "wpa2"),
    "02:0c:e7:46:4f:a2": ("FlipperOneEmu-5G", 36, "5", "open"),
    "02:0c:e7:46:4f:a3": ("FlipperOneEmu-WPA3", 36, "5", "wpa3"),
}

# a tiny guest-side driver: capture on mon0 for N seconds with OUR code, print
# the access points it parsed as one JSON line
DRIVER = r"""
import json, sys
from pomegranate import sniff
secs = float(sys.argv[1]) if len(sys.argv) > 1 else 3.0
aps, frames = {}, 0
for f in sniff.frames(sniff.open_monitor("mon0"), seconds=secs):
    frames += 1
    if f.name in ("beacon", "probe-resp") and f.ssid:
        aps[f.bssid] = {"ssid": f.ssid, "channel": f.channel, "band": f.band,
                        "security": f.security, "signal": f.signal}
print("RESULT", json.dumps({"frames": frames, "aps": aps}))
"""


def survey(con, driver, channel, secs=3):
    """tune to @channel, run the capture driver, return its parsed result"""
    emu.set_channel(con, channel)
    out = con.run(f"sudo env PYTHONPATH={emu.OPT} python3 {driver} {secs}",
                  secs + 40) or []
    for line in out:
        line = line.strip()
        if line.startswith("RESULT "):
            try:
                return json.loads(line[len("RESULT "):])
            except ValueError:
                pass
    return {"frames": 0, "aps": {}, "_raw": " | ".join(out)}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true",
                    help="keep the device afterwards")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    name = f"pomsniff-{os.getpid()}"
    d, con = emu.boot(name, flags=("--wifi",))         # the synthetic air
    try:
        emu.ship(con)
        driver = emu.ship_text(con, DRIVER, "capture.py")
        check("the MT7921 goes into monitor mode", emu.add_monitor(con, "mon0"))

        got = {}
        totals = {}
        for ch in (6, 36):
            r = survey(con, driver, ch)
            totals[ch] = r.get("frames", 0)
            got.update(r.get("aps", {}))

        def seen(bssid):
            exp, g = AIR[bssid], got.get(bssid, {})
            ssid, ch, band, sec = exp
            return (g.get("ssid") == ssid and g.get("channel") == ch and
                    g.get("band") == band and g.get("security") == sec)

        check("frames are captured on both channels",
              totals.get(6, 0) > 0 and totals.get(36, 0) > 0, totals)
        check("the 2.4 GHz networks parse: FlipperOneEmu (open) and -WPA2, on "
              "channel 6",
              seen("02:0c:e7:46:4f:a0") and seen("02:0c:e7:46:4f:a1"),
              {k: got.get(k) for k in list(AIR)[:2]})
        check("the 5 GHz networks parse: FlipperOneEmu-5G (open) and -WPA3 "
              "(SAE), on channel 36",
              seen("02:0c:e7:46:4f:a2") and seen("02:0c:e7:46:4f:a3"),
              {k: got.get(k) for k in list(AIR)[2:]})
        check("a radiotap signal is parsed for each access point",
              all(isinstance(got.get(b, {}).get("signal"), int) for b in AIR),
              {b: got.get(b, {}).get("signal") for b in AIR})
    finally:
        emu.stop(name)
    if not args.keep and d.is_dir() and d.name.startswith("pomsniff-"):
        import shutil
        shutil.rmtree(d, ignore_errors=True)
    print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
          f"{time.time() - t0:.0f} s")
    return 1 if check.failed else 0


if __name__ == "__main__":
    sys.exit(main())
