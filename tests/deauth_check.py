#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks the deauth module end to end on a running Flipper One.

    tests/deauth_check.py [--keep]

Boots FlipperOneEmu with the shared air (`run --wifi-air`) and a medium that
beacons a network (POMEGRANATE-TEST, BSSID 02:00:00:50:4f:4d) with clients joined
to it, starts pomegranated, gives the MT7921 the audit role, opens an engagement
whose scope allows the BSSID, and drives the deauth module over the API:
 - `modules` lists it — red, transmits, needs an audit radio;
 - with the BSSID in scope, `module start deauth` floods deauthentications, which
   reach the air (the medium logs them) — the frames are sent;
 - the medium's clients are knocked off and re-associate;
 - the engagement log records the authorized transmit and the start;
 - an out-of-scope BSSID is refused by the core's gate — on the device.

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
BSSID = "02:00:00:50:4f:4d"                            # the medium's network


def status(con):
    return (emu.pomctl(con, "module status deauth").get("module") or {}) \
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
    name = f"pomdeauth-{os.getpid()}"
    log_path = None
    d, con = emu.boot(name)                            # --wifi-air (the medium)
    medium = None
    try:
        log_path = d / "wifi-air.log"
        medium = emu.start_medium(name, log_path, "--clients", "2")
        emu.ship(con)
        s0 = emu.start_daemon(con)
        mods = emu.pomctl(con, "modules")
        dz = next((m for m in mods.get("modules", [])
                   if m["name"] == "deauth"), None)
        check("deauth is listed: red, transmits, needs an audit radio",
              bool(s0 and ok(s0)) and dz is not None and dz["side"] == "red" and
              dz["transmits"] is True and dz["interfaces"] == ["audit"],
              f"modules={mods} log={emu.daemon_log(con)}")

        ifaces = emu.pomctl(con, "interfaces").get("interfaces", [])
        wifi = [i["name"] for i in ifaces if i["kind"] == "wifi"]
        if not wifi:
            check("a Wi-Fi radio is present to audit", False, f"ifaces={ifaces}")
        else:
            w = wifi[0]
            emu.pomctl(con, f"set-role {w} audit")
            emu.pomctl(con, "engagement-open --name deauth --operator me "
                            "--client Lab --authz SOW-DEAUTH")
            emu.pomctl(con, f"scope-add allow bssid {BSSID}")

            # let the medium's clients find and join the network first
            time.sleep(12)
            before = len(log_path.read_text())

            emu.pomctl(con, f"module configure deauth --bssid {BSSID} "
                            f"--channel 6 --count 40 --interval 0.1")
            start = emu.pomctl(con, "module start deauth")
            sent = 0
            for _ in range(12):                        # the flood is bounded
                time.sleep(1)
                st = status(con)
                sent = st.get("sent", 0)
                if st.get("running") is False and sent:
                    break
            time.sleep(4)                              # clients re-handshake
            tail = log_path.read_text()[before:]
            check("the deauth flood is sent and reaches the air (the medium "
                  "logs the frames)",
                  ok(start) and sent >= 40 and tail.count("deauth") >= 10,
                  f"start={start} sent={sent} on-air={tail.count('deauth')}")
            check("the deauth knocks the medium's clients off: one "
                  "re-associates",
                  "assoc-req" in tail,
                  "; ".join(l.strip() for l in tail.splitlines()
                            if "assoc" in l or "deauth" in l)[-200:])

            log = emu.pomctl(con, "log").get("log", [])
            events = [row.get("event") for row in log]
            check("the engagement log records the authorized transmit and the "
                  "start",
                  "transmit.authorized" in events and "deauth.start" in events,
                  events)

            # the gate holds on the device: an out-of-scope BSSID is refused
            emu.pomctl(con, "module configure deauth --bssid aa:bb:cc:dd:ee:ff")
            refused = emu.pomctl(con, "module start deauth")
            check("an out-of-scope BSSID is refused by the core's gate",
                  refused.get("ok") is False and
                  "out of scope" in str(refused.get("error", "")),
                  f"refused={refused}")
    finally:
        if medium:
            medium.terminate()
        emu.stop(name)
    if not args.keep and d.is_dir() and d.name.startswith("pomdeauth-"):
        import shutil
        shutil.rmtree(d, ignore_errors=True)
    print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
          f"{time.time() - t0:.0f} s")
    return 1 if check.failed else 0


if __name__ == "__main__":
    sys.exit(main())
