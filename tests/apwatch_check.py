#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks the blue evil-twin / rogue-AP detector on a running Flipper One.

    tests/apwatch_check.py [--keep]

Boots FlipperOneEmu with its synthetic air (`run --wifi`: four networks with
distinct SSIDs), and drives the first blue module through the core's API:
 - `modules` lists apwatch — blue side, needs no interface, transmits nothing;
 - with recon surveying the real air, apwatch watches recon's picture and raises
   **nothing** — four genuine, distinctly-named access points (on `02:`
   locally-administered BSSIDs) are not false positives;
 - apwatch stops cleanly;
 - run on the device against a crafted OPEN twin of a real secured network, the
   detector flags it high (open-twin) — the positive the synthetic air cannot
   stage on its own.

Needs a Flipper OS build (scripts/fetch_os.py). Standard library only; run the
device checks one at a time.
"""
import argparse
import os
import pathlib
import re
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import emu                                               # noqa: E402

ok = lambda r: r.get("ok") is True                       # noqa: E731

# the detector on the device: build recon records from two beacons — the real
# secured network and an OPEN twin of it — and analyze them; expect one high
# open-twin finding. (The emulator's WPA2 RSN element is mt7921.c's rsn_ie.)
PROBE = f'''
import sys, struct
sys.path.insert(0, "{emu.OPT}")
from pomegranate import dot11, recon, apdetect
WPA2 = bytes([1,0, 0,0x0f,0xac,4, 1,0, 0,0x0f,0xac,4, 1,0, 0,0x0f,0xac,2, 0,0])
def m(s):
    return bytes(int(x, 16) for x in s.split(":"))
def beacon(ssid, bssid, rsn, cap):
    hdr = struct.pack("<HH", 0x0080, 0) + bytes([0xff]*6) + m(bssid) + m(bssid) + bytes(2)
    body = (struct.pack("<Q", 0) + struct.pack("<H", 100) + struct.pack("<H", cap)
            + bytes([0, len(ssid)]) + ssid.encode() + bytes([3, 1, 6]))
    if rsn is not None:
        body += bytes([48, len(rsn)]) + rsn
    return bytes([0,0,8,0,0,0,0,0]) + hdr + body
try:
    p = recon.Picture()
    p.update(dot11.parse(beacon("FlipperOneEmu-WPA2", "02:0c:e7:46:4f:a1", WPA2, 0x0011)))
    p.update(dot11.parse(beacon("FlipperOneEmu-WPA2", "66:55:44:33:22:11", None, 0x0001)))
    f = apdetect.analyze(p.snapshot()["access_points"])
    print("RESULT", "n", len(f), "kind", f[0]["kind"] if f else "-",
          "sev", f[0]["severity"] if f else "-",
          "ssid", f[0]["ssid"] if f else "-")
except Exception as e:
    print("RESULT error", type(e).__name__, e)
'''


def wait_recon(con, want=4, tries=24):
    for _ in range(tries):
        r = emu.pomctl(con, "recon")
        if len({a["bssid"] for a in r.get("access_points", [])}) >= want:
            return True
        time.sleep(2)
    return False


def wait_apwatch(con, tries=20):
    r = {}
    for _ in range(tries):
        r = emu.pomctl(con, "apwatch")
        st = r.get("status", {})
        if st.get("sweeps", 0) >= 1 and st.get("access_points", 0) >= 4:
            return r
        time.sleep(2)
    return r


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true",
                    help="keep the device afterwards")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    name = f"pomaw-{os.getpid()}"
    d, con = emu.boot(name, flags=("--wifi",))           # the synthetic air
    try:
        emu.ship(con)
        s0 = emu.start_daemon(con)
        mods = emu.pomctl(con, "modules")
        aw = next((m for m in mods.get("modules", [])
                   if m["name"] == "apwatch"), None)
        check("apwatch is listed: the first blue module — blue side, needs no "
              "interface, transmits nothing",
              bool(s0 and ok(s0)) and aw is not None and
              aw["side"] == "blue" and aw["interfaces"] == [] and
              aw["transmits"] is False and aw["running"] is False,
              f"modules={mods} log={emu.daemon_log(con)}")

        ifaces = emu.pomctl(con, "interfaces").get("interfaces", [])
        wifi = [i["name"] for i in ifaces if i["kind"] == "wifi"]
        if not wifi:
            check("a Wi-Fi radio is present to audit", False, f"ifaces={ifaces}")
        else:
            emu.pomctl(con, f"set-role {wifi[0]} audit")
            emu.pomctl(con, "module configure recon --channels 6,36 --dwell 0.5")
            emu.pomctl(con, "module start recon")
            seen = wait_recon(con, want=4)
            emu.pomctl(con, "module start apwatch")
            r = wait_apwatch(con)
            st = r.get("status", {})
            check("apwatch watches recon's real air and raises nothing — four "
                  "genuine, distinctly-named APs are not false positives",
                  seen and ok(r) and st.get("watching") is True and
                  st.get("sweeps", 0) >= 1 and st.get("access_points", 0) >= 4
                  and r.get("findings") == [] and st.get("worst") is None,
                  f"apwatch={r} recon_seen={seen}")

            stop = emu.pomctl(con, "module stop apwatch")
            check("apwatch stops cleanly",
                  ok(stop) and (stop.get("module") or {}).get("running")
                  is False, f"stop={stop}")
            emu.pomctl(con, "module stop recon")

        # the detector flags an open twin of a real network, on the device
        emu.ship_text(con, PROBE, "awprobe.py")
        out = " ".join(con.run(f"sudo env PYTHONPATH={emu.OPT} python3 "
                               f"/tmp/awprobe.py 2>&1", 30) or [])
        m = re.search(r"RESULT n (\S+) kind (\S+) sev (\S+) ssid (\S+)", out)
        check("the detector flags an OPEN twin of a real secured network high "
              "(open-twin), on the device",
              bool(m) and m.group(1) == "1" and m.group(2) == "open-twin" and
              m.group(3) == "high" and m.group(4) == "FlipperOneEmu-WPA2",
              f"probe out: {out}")
    finally:
        emu.stop(name)
    if not args.keep and d.is_dir() and d.name.startswith("pomaw-"):
        import shutil
        shutil.rmtree(d, ignore_errors=True)
    print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
          f"{time.time() - t0:.0f} s")
    return 1 if check.failed else 0


if __name__ == "__main__":
    sys.exit(main())
