#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks the recon module end to end on a running Flipper One.

    tests/recon_check.py [--keep]

Boots FlipperOneEmu with its synthetic air (`run --wifi`: four networks across
2.4 and 5 GHz), starts pomegranated, gives the MT7921 the audit role, and drives
the recon module through the core's API:
 - `modules` lists recon — both sides, needs an audit radio, transmits nothing;
 - `module start recon` puts the radio into monitor mode and begins the survey;
 - hopping channels 6 and 36, the live picture fills with all four access points,
   each with the right SSID, channel, band and security (open / WPA2 / WPA3);
 - `module stop recon` ends the survey and tears the monitor interface down.

Needs a Flipper OS build (scripts/fetch_os.py). Standard library only; run the
device checks one at a time.
"""
import argparse
import os
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import emu                                             # noqa: E402

ok = lambda r: r.get("ok") is True                     # noqa: E731

# the synthetic air's four networks: bssid -> (ssid, channel, band, security)
AIR = {
    "02:0c:e7:46:4f:a0": ("FlipperOneEmu", 6, "2.4", "open"),
    "02:0c:e7:46:4f:a1": ("FlipperOneEmu-WPA2", 6, "2.4", "wpa2"),
    "02:0c:e7:46:4f:a2": ("FlipperOneEmu-5G", 36, "5", "open"),
    "02:0c:e7:46:4f:a3": ("FlipperOneEmu-WPA3", 36, "5", "wpa3"),
}


def wait_for_aps(con, want=4, timeout=30):
    """poll the recon picture until it holds @want access points, or time out"""
    end = time.time() + timeout
    r = {}
    while time.time() < end:
        r = emu.pomctl(con, "recon")
        aps = {a["bssid"]: a for a in r.get("access_points", [])}
        if len(aps) >= want:
            return r, aps
        time.sleep(2)
    return r, {a["bssid"]: a for a in r.get("access_points", [])}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true",
                    help="keep the device afterwards")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    name = f"pomrecon-{os.getpid()}"
    d, con = emu.boot(name, flags=("--wifi",))         # the synthetic air
    try:
        emu.ship(con)
        s0 = emu.start_daemon(con)
        mods = emu.pomctl(con, "modules")
        recon_desc = next((m for m in mods.get("modules", [])
                           if m["name"] == "recon"), None)
        check("recon is listed: both sides, needs an audit radio, transmits "
              "nothing",
              bool(s0 and ok(s0)) and recon_desc is not None and
              recon_desc["side"] == "both" and
              recon_desc["interfaces"] == ["audit"] and
              recon_desc["transmits"] is False and
              recon_desc["running"] is False,
              f"modules={mods} log={emu.daemon_log(con)}")

        ifaces = emu.pomctl(con, "interfaces").get("interfaces", [])
        wifi = [i["name"] for i in ifaces if i["kind"] == "wifi"]
        if not wifi:
            check("a Wi-Fi radio is present to audit", False, f"ifaces={ifaces}")
        else:
            w = wifi[0]
            emu.pomctl(con, f"set-role {w} audit")
            # a quick two-channel sweep so the test is brisk
            emu.pomctl(con, "module configure recon --channels 6,36 --dwell 0.5")
            start = emu.pomctl(con, "module start recon")
            st = (start.get("module") or {}).get("status", {})
            check("recon starts on the audit radio, in monitor mode",
                  ok(start) and st.get("scanning") is True and
                  st.get("audit") == w and st.get("monitor"),
                  f"start={start} log={emu.daemon_log(con)}")

            r, aps = wait_for_aps(con, want=4)

            def seen(bssid):
                exp, g = AIR[bssid], aps.get(bssid, {})
                ssid, ch, band, sec = exp
                return (g.get("ssid") == ssid and g.get("channel") == ch and
                        g.get("band") == band and g.get("security") == sec)

            check("the survey finds both 2.4 GHz networks on channel 6 "
                  "(FlipperOneEmu open, -WPA2)",
                  seen("02:0c:e7:46:4f:a0") and seen("02:0c:e7:46:4f:a1"),
                  {k: aps.get(k) for k in list(AIR)[:2]})
            check("the survey finds both 5 GHz networks on channel 36 "
                  "(FlipperOneEmu-5G open, -WPA3)",
                  seen("02:0c:e7:46:4f:a2") and seen("02:0c:e7:46:4f:a3"),
                  {k: aps.get(k) for k in list(AIR)[2:]})
            check("recon reports it is scanning and has swept the channels",
                  r.get("status", {}).get("scanning") is True and
                  r.get("status", {}).get("sweeps", 0) >= 1,
                  r.get("status"))

            stop = emu.pomctl(con, "module stop recon")
            gone = con.run("sudo iw dev pom0 info 2>&1; echo rc=$?", 20) or []
            check("stopping recon ends the survey and removes the monitor "
                  "interface",
                  ok(stop) and (stop.get("module") or {}).get("running")
                  is False and any("rc=" in x and not x.endswith("rc=0")
                                   for x in gone),
                  f"stop={stop} iw={gone}")
    finally:
        emu.stop(name)
    if not args.keep and d.is_dir() and d.name.startswith("pomrecon-"):
        import shutil
        shutil.rmtree(d, ignore_errors=True)
    print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
          f"{time.time() - t0:.0f} s")
    return 1 if check.failed else 0


if __name__ == "__main__":
    sys.exit(main())
