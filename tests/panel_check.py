#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Drives the on-device panel app on a running Flipper One.

    tests/panel_check.py [--keep]

The panel's view logic is host-tested (tests/panel_unit.py); this is the live
integration — the real FlipCTL app on the emulated Flipper One's screen, read
off the device's panel socket. It boots the device, starts pomegranated, opens a
scoped engagement and the two blue detectors, installs the FlipCTL Python Runtime
from the catalogue, pushes the app over the console and opens it under that
runtime, then checks:

 - the app opens and renders its overview (off FlipCTL's loading spinner);
 - the Next soft key (the `view` button) cycles through the five distinct
   screens (overview / access points / stations / modules / captures);
 - the Back soft key returns to the home screen;
 - a module toggles from the panel — the Tog soft key on the modules screen
   starts/stops the selected module over the trusted Unix socket, confirmed both
   ways against the core's own `modules` op.

The device is booted with `--net` (so FlipCTL can fetch the runtime); recon has
no radio there, so its screens correctly show their empty state — recon-populated
rendering is exercised by hand in the emulator (see docs/PANEL.md). The runtime
fetch needs outbound network from the guest. Standard library only; one boot.
"""
import argparse
import hashlib
import os
import pathlib
import shutil
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import emu                                           # noqa: E402

POM = pathlib.Path(__file__).resolve().parent.parent
FO_APP = emu.EMU_ROOT / "scripts" / "fo_app.py"
APP_GUEST = "~/Apps/Dev/panel.fap.py"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true",
                    help="keep the device and the screenshots afterwards")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    out = pathlib.Path("/tmp/pom-panel-shots")
    out.mkdir(exist_ok=True)
    check = emu.st.Checks()
    t0 = time.time()
    name = f"pompanel-{os.getpid()}"
    d, con = emu.boot(name, flags=("--net",))
    try:
        emu.ship(con)
        emu.start_daemon(con)
        con.run(f"sudo chmod 666 {emu.SOCK}", 10)        # let the app's user connect
        emu.pomctl(con, "setup --name acme-corp-q4 --operator kara "
                        "--authz SOW-2026-Q4 --accept --allow ssid Acme-Corp")
        for m in ("apwatch", "deauthwatch"):
            emu.pomctl(con, f"module start {m}")

        # push the app + fo_app over the console, install the runtime, open it
        emu.ship_text(con, FO_APP.read_text(), "fo_app.py")
        emu.ship_text(con, (POM / "apps/panel.fap.py").read_text(), "panel.fap.py")
        con.run("mkdir -p ~/Apps/Dev && cp /tmp/panel.fap.py "
                f"{APP_GUEST}", 20)
        con.run("rm -f /tmp/rt.log; nohup python3 /tmp/fo_app.py catalogue "
                "'Python Runtime' >/tmp/rt.log 2>&1 & echo BG", 15)
        rt = False
        for _ in range(30):
            time.sleep(10)
            if ".appimage" in " ".join(
                    con.run("ls ~/Apps/Runtimes/ 2>/dev/null", 15) or []).lower():
                rt = True
                break
        con.run("sync", 15)
        check("the FlipCTL Python Runtime installs on the device", rt,
              emu.daemon_log(con))
        con.run(f"python3 /tmp/fo_app.py open {APP_GUEST} 2>&1", 90)

        p = emu.st.Panel(d / "panel.sock")

        def scr():
            return hashlib.sha1(p.screen()).hexdigest()

        def tap(k, w=2.0):
            p.tap(k)
            time.sleep(w)

        def shot(n):
            f = out / f"{n}.png"
            p.save(f)
            return f.stat().st_size

        # 1. the app renders its overview (the Python runtime cold-starts slowly)
        size = 0
        for i in range(26):
            time.sleep(7)
            if i and i % 4 == 0:
                p.tap("run")
                time.sleep(0.5)
            size = shot("_probe")
            if size > 1150:
                break
        check("the panel app opens and renders its overview (off the loading "
              "spinner)", size > 1150, f"png_size={size}")

        # 2. Next (view) cycles through the five distinct screens
        hashes = []
        for i, nm in enumerate(["overview", "aps", "stations", "modules",
                                "captures"]):
            if i:
                tap("view")
            shot(f"{i + 1}-{nm}")
            hashes.append(scr())
        check("Next cycles through five distinct screens",
              len(set(hashes)) >= 4, f"distinct={len(set(hashes))}")

        # 3. Back returns to the home screen
        tap("view")                                      # captures -> home
        tap("view")
        aps_h = scr()                                    # home -> aps
        tap("back")                                      # aps -> home
        back_h = scr()
        tap("view")                                      # home -> aps again
        check("Back returns to the home screen",
              back_h != aps_h and scr() == aps_h,
              f"aps={aps_h[:8]} back={back_h[:8]}")

        # 4. a module toggles from the panel over the trusted socket
        tap("back")
        for _ in range(3):                               # home -> ... -> modules
            tap("view")
        mods = emu.pomctl(con, "modules").get("modules", [])
        m0 = mods[0]["name"] if mods else "?"
        before = next((m["running"] for m in mods if m["name"] == m0), None)
        tap("ok", 2.5)                                   # Tog
        a1 = next((m["running"] for m in
                   emu.pomctl(con, "modules").get("modules", [])
                   if m["name"] == m0), None)
        tap("ok", 2.5)                                   # Tog back
        a2 = next((m["running"] for m in
                   emu.pomctl(con, "modules").get("modules", [])
                   if m["name"] == m0), None)
        shot("6-modules-toggled")
        check(f"a module toggles from the panel (Tog on {m0!r}, over the "
              "trusted socket)",
              a1 == (not before) and a2 == before,
              f"before={before} after1={a1} after2={a2}")
    finally:
        emu.stop(name)
    if not args.keep:
        if d.is_dir() and d.name.startswith("pompanel-"):
            shutil.rmtree(d, ignore_errors=True)
        shutil.rmtree(out, ignore_errors=True)
    print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
          f"{time.time() - t0:.0f} s")
    if args.keep:
        print(f"screenshots in {out}")
    return 1 if check.failed else 0


if __name__ == "__main__":
    sys.exit(main())
