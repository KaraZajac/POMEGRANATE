#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks the live BLE scan on a running Flipper One.

    tests/ble_check.py [--keep]

Boots FlipperOneEmu with the shared Bluetooth LE air (`run --bt-air`) and a
scene of advertisers on it (FlipperOneEmu `scripts/bt_air.py`: an iPhone,
AirPods, an AirTag, an iBeacon, Eddystone, Fast Pair, Swift Pair, a SmartTag, a
Tile, a heart-rate strap), then starts the blescan module and reads the `ble`
op: the controller comes up, the LE scan runs, and the advertisers are captured
into the device table — by address, name, services and manufacturer.

Needs a Flipper OS build (scripts/fetch_os.py). Standard library only; one
guest, torn down afterwards unless you pass --keep.
"""
import argparse
import os
import pathlib
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import emu                                             # noqa: E402

ok = lambda r: r.get("ok") is True                     # noqa: E731


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true", help="keep the device afterwards")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    name = f"pomble-{os.getpid()}"
    d, con = emu.boot(name, flags=("--bt-air",))
    scene = None
    try:
        # the scene of advertisers on the shared BLE air (host side)
        scene = subprocess.Popen(
            [sys.executable, str(emu.EMU_ROOT / "scripts" / "bt_air.py"),
             "-n", name], stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        emu.ship(con)
        s0 = emu.start_daemon(con)
        start = emu.pomctl(con, "module start blescan")
        st = emu.pomctl(con, "ble").get("status", {})
        check("the BT controller is present and blescan starts a live scan",
              bool(s0 and ok(s0)) and st.get("available") is True
              and ok(start) and st.get("running") is True,
              f"start={start} status={st} log={emu.daemon_log(con)}")

        # the advertisers on the air are captured into the device table
        devs = []
        for _ in range(30):
            time.sleep(2)
            devs = emu.pomctl(con, "ble").get("devices", [])
            if len(devs) >= 3 and any((x.get("mfg") or {}).get("company") == 0x4c
                                      for x in devs):
                break

        check("the live scan captures several advertisers off the air",
              len(devs) >= 3, f"devices={[x['addr'] for x in devs]}")
        apple = [x for x in devs if (x.get("mfg") or {}).get("company") == 0x4c]
        named = [x for x in devs if x.get("name")]
        services = [x for x in devs if x.get("services")]
        check("the scene is recognisable: an Apple advertiser, a named device, "
              "and one advertising a service",
              bool(apple) and bool(named) and bool(services),
              f"apple={len(apple)} named={[x.get('name') for x in named]} "
              f"services={len(services)}")

        stop = emu.pomctl(con, "module stop blescan")
        check("blescan stops cleanly",
              ok(stop) and emu.pomctl(con, "ble").get("status", {})
              .get("running") is False, f"stop={stop}")

        dt = int(time.time() - t0)
        print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
              f"4 checks, {dt}s")
        return 1 if check.failed else 0
    finally:
        if scene is not None:
            scene.terminate()
        emu.stop(name)
        if not args.keep and d.is_dir() and d.name.startswith("pomble-"):
            import shutil
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
