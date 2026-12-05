#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks WPA3 downgrade detection against a real transition AP, over the air.

    tests/downgrade_live_check.py [--keep]

The emulator's shared-air medium can now beacon a WPA2+WPA3 transition network
(FlipperOneEmu `wifi_air.py --beacon-security wpa3-transition`). This boots the
shared air (`run --wifi-air`), has the medium stand such a network, runs recon,
and reads the `downgrade` op: recon hears the transition AP over the air and the
analyzer flags it downgrade-susceptible (both a PSK and an SAE AKM in one BSS).
This is the real-AP version of what `downgrade_check` proved against a crafted
beacon.

Needs a Flipper OS build (scripts/fetch_os.py). Standard library only.
"""
import argparse
import os
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import emu                                               # noqa: E402

ok = lambda r: r.get("ok") is True                       # noqa: E731
SSID = "CorpWiFi"
BSSID = "02:00:00:50:4f:4d"                              # the medium's network


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true", help="keep the device afterwards")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    name = f"pomdglive-{os.getpid()}"
    d, con = emu.boot(name)                              # --wifi-air (the medium)
    medium = None
    try:
        medium = emu.start_medium(name, d / "wifi-air.log", "--no-clients",
                                  "--beacon-ssid", SSID, "--beacon-channel", "6",
                                  "--beacon-security", "wpa3-transition")
        emu.ship(con)
        s0 = emu.start_daemon(con)
        wifi = [i["name"] for i in emu.pomctl(con, "interfaces")
                .get("interfaces", []) if i["kind"] == "wifi"]
        w = wifi[0] if wifi else None
        emu.pomctl(con, f"set-role {w} audit")
        emu.pomctl(con, "module configure recon --channels 6")   # pin to the beacon
        start = emu.pomctl(con, "module start recon")
        check("the daemon is up and recon is scanning channel 6",
              bool(s0 and ok(s0)) and ok(start), f"start={start}")

        # recon hears the transition AP over the air and flags it downgradable
        ap_rec, dg = {}, {}
        for _ in range(24):
            time.sleep(2)
            dg = emu.pomctl(con, "downgrade")
            ap_rec = next((a for a in dg.get("access_points", [])
                           if a.get("bssid") == BSSID or a.get("ssid") == SSID), {})
            if ap_rec.get("transition"):
                break

        check("recon hears the medium's transition network over the air",
              ap_rec.get("bssid") == BSSID or ap_rec.get("ssid") == SSID,
              f"ap={ap_rec}")
        check("the analyzer flags it downgrade-susceptible (PSK + SAE in one BSS)",
              ap_rec.get("transition") is True
              and ap_rec.get("suite") == "wpa3-transition"
              and "PSK" in (ap_rec.get("akms") or [])
              and "SAE" in (ap_rec.get("akms") or []), f"ap={ap_rec}")
        down = {a.get("bssid") for a in dg.get("downgradable", [])}
        check("the downgrade op lists it as downgradable",
              ok(dg) and dg.get("count", 0) >= 1 and BSSID in down,
              f"downgrade={dg}")

        emu.pomctl(con, "module stop recon")
        print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
              f"4 checks, {int(time.time() - t0)}s")
        return 1 if check.failed else 0
    finally:
        if medium is not None:
            medium.terminate()
        emu.stop(name)
        if not args.keep and d.is_dir() and d.name.startswith("pomdglive-"):
            import shutil
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
