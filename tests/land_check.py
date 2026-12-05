#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks the rogue-AP man-in-the-middle land, end to end, on a Flipper One.

    tests/land_check.py [--keep]

The whole red flow, over the shared air, now that the emulator's clients speak
IP (FlipperOneEmu `run --wifi-air`, air_ip): the device raises a rogue access
point and runs our DHCP server and captive portal behind it; a client on the
medium joins the open AP, takes a lease from our DHCP, runs its OS captive-portal
check, is redirected to our sign-in page, and submits a login — which the portal
captures. Associate, lease, land, harvest: the loop M4 built the pieces for, now
driven over the air rather than over loopback.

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
SSID = "POMEGRANATE-FREEWIFI"
CIDR = "10.42.0.1/24"


def mstatus(con, name):
    return (emu.pomctl(con, f"module status {name}").get("module") or {}) \
        .get("status", {})


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true", help="keep the device afterwards")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    name = f"pomland-{os.getpid()}"
    d, con = emu.boot(name)                            # --wifi-air (the medium)
    medium = None
    try:
        medium = emu.start_medium(name, d / "wifi-air.log", "--no-beacon",
                                  "--clients", "1", "--beacon-channel", "6")
        emu.ship(con)
        s0 = emu.start_daemon(con)
        wifi = [i["name"] for i in emu.pomctl(con, "interfaces")
                .get("interfaces", []) if i["kind"] == "wifi"]
        w = wifi[0] if wifi else None

        emu.pomctl(con, f"set-role {w} audit")
        emu.pomctl(con, "engagement-open --name land --operator me "
                        "--client Lab --authz SOW-LAND")
        emu.pomctl(con, f"scope-add allow ssid {SSID}")
        emu.pomctl(con, f"module configure rogue-ap --ssid {SSID} --channel 6")
        emu.pomctl(con, f"module configure dhcp --address {CIDR} --lease 600")
        emu.pomctl(con, f"module configure portal --address {CIDR}")
        r = emu.pomctl(con, "module start rogue-ap")
        dh = emu.pomctl(con, "module start dhcp")
        po = emu.pomctl(con, "module start portal")
        check("the rogue AP, DHCP and portal all start on the audit radio",
              bool(s0 and ok(s0)) and ok(r) and ok(dh) and ok(po)
              and mstatus(con, "rogue-ap").get("running") is True,
              f"rogue={r} dhcp={dh} portal={po} log={emu.daemon_log(con)}")

        # the client joins, leases, and lands on the portal — over the air
        joined = leased = captured = False
        for _ in range(45):
            time.sleep(2)
            if (mstatus(con, "rogue-ap").get("clients") or []):
                joined = True
            if emu.pomctl(con, "dhcp").get("status", {}).get("count", 0) >= 1:
                leased = True
            if emu.pomctl(con, "portal").get("captures", []):
                captured = True
            if joined and leased and captured:
                break

        check("a client on the air associates to the rogue AP",
              joined, f"rogue={mstatus(con, 'rogue-ap')}")
        dhcp = emu.pomctl(con, "dhcp").get("status", {})
        check("the client takes a lease from our DHCP server, over the air",
              leased and dhcp.get("count", 0) >= 1, f"dhcp={dhcp}")
        caps = emu.pomctl(con, "portal").get("captures", [])
        check("the client lands on the portal and a login is captured "
              "(username + hash, no plaintext)",
              captured and caps and caps[0].get("username")
              and caps[0].get("hash") and "password" not in caps[0],
              f"captures={caps}")

        log = [row.get("event") for row in emu.pomctl(con, "log").get("log", [])]
        check("the engagement log records the whole chain",
              "rogue-ap.start" in log and "dhcp.lease" in log
              and "portal.capture" in log, f"events={sorted(set(log))}")

        dt = int(time.time() - t0)
        print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
              f"5 checks, {dt}s")
        return 1 if check.failed else 0
    finally:
        if medium is not None:
            medium.terminate()
        emu.stop(name)
        if not args.keep and d.is_dir() and d.name.startswith("pomland-"):
            import shutil
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
