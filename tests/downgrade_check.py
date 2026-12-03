#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks the WPA3 transition-mode downgrade analysis on a running Flipper One.

    tests/downgrade_check.py [--keep]

Boots FlipperOneEmu with its synthetic air (`run --wifi`: four networks, among
them a real WPA2-PSK and a real WPA3-SAE access point), runs recon, and reads
the `downgrade` op:
 - recon's survey classifies the real APs precisely — the WPA2 one as PSK (not
   transition), the WPA3 one as SAE with management-frame protection required
   (not transition) — with zero false transition positives (the emulator has no
   transition BSS);
 - the analyzer, run on the device against a crafted WPA2+WPA3 transition beacon,
   flags it downgrade-susceptible.

Needs a Flipper OS build (scripts/fetch_os.py). Standard library only.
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
WPA2_BSSID = "02:0c:e7:46:4f:a1"                         # the synthetic -WPA2 AP
WPA3_BSSID = "02:0c:e7:46:4f:a3"                         # the synthetic -WPA3 AP

# the analyzer on the device: parse a crafted WPA2+WPA3 transition beacon and
# fold it into recon's picture; it should come back downgrade-susceptible.
PROBE = f'''
import sys, struct
sys.path.insert(0, "{emu.OPT}")
from pomegranate import dot11, recon
TRANS = bytes([1,0, 0,0x0f,0xac,4, 1,0, 0,0x0f,0xac,4, 2,0,
               0,0x0f,0xac,2, 0,0x0f,0xac,8, 0x80,0])
def m(s):
    return bytes(int(x, 16) for x in s.split(":"))
try:
    bssid = m("02:00:00:00:00:aa")
    hdr = struct.pack("<HH", 0x0080, 0) + bytes([0xff]*6) + bssid + bssid + bytes(2)
    body = (struct.pack("<Q", 0) + struct.pack("<H", 100) + struct.pack("<H", 0x0011)
            + bytes([0, 8]) + b"CorpWiFi" + bytes([3, 1, 6])
            + bytes([48, len(TRANS)]) + TRANS)
    f = dot11.parse(bytes([0,0,8,0,0,0,0,0]) + hdr + body)
    p = recon.Picture(); p.update(f)
    ap = p.snapshot()["access_points"][0]
    print("RESULT", "transition", ap["transition"], "suite", ap["suite"],
          "akms", ",".join(ap["akms"]))
except Exception as e:
    print("RESULT error", type(e).__name__, e)
'''


def survey(con, want, tries=24):
    r, aps = {}, {}
    for _ in range(tries):
        r = emu.pomctl(con, "downgrade")
        aps = {a["bssid"]: a for a in r.get("access_points", [])}
        if want <= set(aps):
            return r, aps
        time.sleep(2)
    return r, aps


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true",
                    help="keep the device afterwards")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    name = f"pomdg-{os.getpid()}"
    d, con = emu.boot(name, flags=("--wifi",))           # the synthetic air
    try:
        emu.ship(con)
        s0 = emu.start_daemon(con)
        ifaces = emu.pomctl(con, "interfaces").get("interfaces", [])
        wifi = [i["name"] for i in ifaces if i["kind"] == "wifi"]
        if not (s0 and ok(s0) and wifi):
            check("a Wi-Fi radio is present and the daemon is up", False,
                  f"status={s0} ifaces={ifaces} log={emu.daemon_log(con)}")
        else:
            emu.pomctl(con, f"set-role {wifi[0]} audit")
            emu.pomctl(con, "module start recon")
            r, aps = survey(con, {WPA2_BSSID, WPA3_BSSID})
            w2, w3 = aps.get(WPA2_BSSID, {}), aps.get(WPA3_BSSID, {})

            check("recon classifies the real WPA2 AP as PSK (not transition) and "
                  "the WPA3 AP as SAE with MFP required (not transition)",
                  w2.get("suite") == "wpa2" and w2.get("transition") is False and
                  "PSK" in (w2.get("akms") or []) and
                  w3.get("suite") == "wpa3-sae" and
                  w3.get("transition") is False and
                  w3.get("mfp") == "required" and
                  "SAE" in (w3.get("akms") or []),
                  f"wpa2={w2} wpa3={w3}")

            check("no network is a false transition positive (the synthetic air "
                  "has no transition BSS)",
                  ok(r) and r.get("count") == 0 and r.get("downgradable") == [],
                  f"downgrade={r}")

            emu.pomctl(con, "module stop recon")

        # the analyzer flags a crafted transition beacon, on the device
        emu.ship_text(con, PROBE, "dgprobe.py")
        out = " ".join(con.run(f"sudo env PYTHONPATH={emu.OPT} python3 "
                               f"/tmp/dgprobe.py 2>&1", 30) or [])
        m = re.search(r"RESULT transition (\S+) suite (\S+) akms (\S+)", out)
        check("the analyzer flags a WPA2+WPA3 transition beacon downgrade-"
              "susceptible, on the device",
              bool(m) and m.group(1) == "True" and
              m.group(2) == "wpa3-transition" and m.group(3) == "PSK,SAE",
              f"probe out: {out}")
    finally:
        emu.stop(name)
    if not args.keep and d.is_dir() and d.name.startswith("pomdg-"):
        import shutil
        shutil.rmtree(d, ignore_errors=True)
    print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
          f"{time.time() - t0:.0f} s")
    return 1 if check.failed else 0


if __name__ == "__main__":
    sys.exit(main())
