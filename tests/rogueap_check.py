#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks the rogue AP end to end on a running Flipper One.

    tests/rogueap_check.py [--keep]

Boots FlipperOneEmu with the shared air (`run --wifi-air`) and a medium carrying
one client, starts pomegranated, gives the MT7921 the audit role, opens an
engagement whose scope allows the SSID, and drives the rogue-ap module over the
API:
 - `modules` lists it — red, transmits, needs an audit radio;
 - with the SSID in scope, `module start rogue-ap` raises an access point on the
   chip (it enters AP mode, wpa_supplicant);
 - the medium's client joins it (it shows as an associated station);
 - the engagement log records the authorized transmit and the start;
 - stopping it ends the AP;
 - an out-of-scope SSID is refused by the core's gate — on the device.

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
SSID = "POMEGRANATE-EVIL"
SIM0 = "06:4f:4d:00:00:01"                             # the medium's first client


def ap_type(con, w):
    return "type AP" in " ".join(con.run(f"sudo iw dev {w} info 2>&1", 20) or [])


def status(con):
    return (emu.pomctl(con, "module status rogue-ap").get("module") or {}) \
        .get("status", {})


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true",
                    help="keep the device afterwards")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    name = f"pomrogue-{os.getpid()}"
    d, con = emu.boot(name)                            # --wifi-air (the medium)
    medium = None
    try:
        medium = emu.start_medium(name, d / "wifi-air.log", "--no-beacon",
                                  "--clients", "1", "--beacon-channel", "6")
        emu.ship(con)
        s0 = emu.start_daemon(con)
        mods = emu.pomctl(con, "modules")
        rogue = next((m for m in mods.get("modules", [])
                      if m["name"] == "rogue-ap"), None)
        check("rogue-ap is listed: red, transmits, needs an audit radio",
              bool(s0 and ok(s0)) and rogue is not None and
              rogue["side"] == "red" and rogue["transmits"] is True and
              rogue["interfaces"] == ["audit"],
              f"modules={mods} log={emu.daemon_log(con)}")

        ifaces = emu.pomctl(con, "interfaces").get("interfaces", [])
        wifi = [i["name"] for i in ifaces if i["kind"] == "wifi"]
        if not wifi:
            check("a Wi-Fi radio is present to audit", False, f"ifaces={ifaces}")
        else:
            w = wifi[0]
            emu.pomctl(con, f"set-role {w} audit")
            emu.pomctl(con, "engagement-open --name rogue --operator me "
                            "--client Lab --authz SOW-ROGUE")
            emu.pomctl(con, f"scope-add allow ssid {SSID}")
            emu.pomctl(con, f"module configure rogue-ap --ssid {SSID} "
                            f"--channel 6")
            start = emu.pomctl(con, "module start rogue-ap")
            check("with the SSID in scope, the rogue AP starts and the chip is "
                  "an access point",
                  ok(start) and status(con).get("running") is True and
                  ap_type(con, w),
                  f"start={start} log={emu.daemon_log(con)}")

            # the medium's client hears the beacon and associates
            joined = False
            for _ in range(14):
                time.sleep(2)
                if SIM0 in (status(con).get("clients") or []):
                    joined = True
                    break
            check("the medium's client joins the rogue AP (an associated "
                  "station)", joined, f"status={status(con)}")

            log = emu.pomctl(con, "log").get("log", [])
            events = [row.get("event") for row in log]
            check("the engagement log records the authorized transmit and the "
                  "start",
                  "transmit.authorized" in events and
                  "rogue-ap.start" in events, events)

            stop = emu.pomctl(con, "module stop rogue-ap")
            check("stopping the rogue AP ends the access point",
                  ok(stop) and status(con).get("running") is False and
                  not ap_type(con, w), f"stop={stop}")

            # the scope gate holds on the device: an out-of-scope SSID is refused
            emu.pomctl(con, "module configure rogue-ap --ssid CorpNet-SECURE")
            refused = emu.pomctl(con, "module start rogue-ap")
            check("an out-of-scope SSID is refused by the core's gate",
                  refused.get("ok") is False and
                  "out of scope" in str(refused.get("error", "")) and
                  not ap_type(con, w), f"refused={refused}")
    finally:
        if medium:
            medium.terminate()
        emu.stop(name)
    if not args.keep and d.is_dir() and d.name.startswith("pomrogue-"):
        import shutil
        shutil.rmtree(d, ignore_errors=True)
    print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
          f"{time.time() - t0:.0f} s")
    return 1 if check.failed else 0


if __name__ == "__main__":
    sys.exit(main())
