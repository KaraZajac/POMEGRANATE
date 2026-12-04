#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The blue deauth-flood detector against a real flood, on two Flipper Ones.

    tests/deauthwatch_check.py [--keep]

The blue pair of the red `deauth` module, over the air. Two emulated Flipper
Ones share one air (`run --wifi-air`), joined by one medium (scripts/wifi_air.py)
that beacons POMEGRANATE-TEST (02:00:00:50:4f:4d) on channel 6. Red, on one
Flipper, floods that BSS with broadcast deauthentications (the `deauth` module,
scope-gated at the core). Blue, on the other, surveys the air (recon) and
watches it (deauthwatch), and must catch the flood:
 - deauth is listed red/transmits/audit on red; deauthwatch is blue/no-radio/
   no-tx on blue;
 - red's flood is authorized and sent (logged);
 - blue's recon hears the deauths over the air and deauthwatch raises one high
   `deauth-flood` finding for the BSS and logs a `deauthwatch.alert` into blue's
   engagement.

Needs a Flipper OS build (scripts/fetch_os.py). Standard library only; run it on
its own (two devices boot).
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
BSSID = "02:00:00:50:4f:4d"                            # the medium's network
COUNT = 80                                             # flood frames red sends


def launch(name):
    d = emu.EMU_ROOT / "devices" / name
    if d.exists():
        sys.exit(f"{d} exists already")
    run = [sys.executable, str(emu.LAUNCHER), "run", "-n", name, "--detach",
           "--linux", "--wifi-air", "--kernel-args",
           "systemd.mask=serial-getty@flipserial0.service"]
    if subprocess.run(run).returncode:
        sys.exit(f"{name} did not start")
    return d


def wifi_iface(con):
    ifs = emu.pomctl(con, "interfaces").get("interfaces", [])
    w = [i["name"] for i in ifs if i["kind"] == "wifi"]
    return w[0] if w else None


def deauth_status(con):
    return (emu.pomctl(con, "module status deauth").get("module") or {}) \
        .get("status", {})


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    RED, BLUE = f"pomdwr-{os.getpid()}", f"pomdwb-{os.getpid()}"
    dR, dB = launch(RED), launch(BLUE)                 # both boot concurrently
    cR, cB = emu.Console(dR / "linux.sock"), emu.Console(dB / "linux.sock")
    medium = None
    try:
        if not (cR.ready(600) and cB.ready(600)):
            sys.exit("a guest console did not come up")
        # one medium joins both Flippers and beacons the target BSS on ch6
        medium = emu.start_medium(RED, dR / "wifi-air.log", "-n", BLUE,
                                  "--no-clients")
        emu.ship(cR)
        emu.ship(cB)
        sR = emu.start_daemon(cR)
        sB = emu.start_daemon(cB)

        dz = next((m for m in emu.pomctl(cR, "modules").get("modules", [])
                   if m["name"] == "deauth"), None)
        check("red: deauth is listed (red, transmits, needs an audit radio)",
              bool(sR and ok(sR)) and dz is not None and dz["side"] == "red"
              and dz["transmits"] is True and dz["interfaces"] == ["audit"],
              f"deauth={dz} log={emu.daemon_log(cR)}")
        dw = next((m for m in emu.pomctl(cB, "modules").get("modules", [])
                   if m["name"] == "deauthwatch"), None)
        check("blue: deauthwatch is listed (blue, owns no radio, transmits "
              "nothing)",
              bool(sB and ok(sB)) and dw is not None and dw["side"] == "blue"
              and dw["interfaces"] == [] and dw["transmits"] is False,
              f"deauthwatch={dw} log={emu.daemon_log(cB)}")

        wR, wB = wifi_iface(cR), wifi_iface(cB)
        if not (wR and wB):
            check("both Flippers have a Wi-Fi radio to use", False,
                  f"red={wR} blue={wB}")
        else:
            # blue surveys and watches channel 6 first
            emu.pomctl(cB, f"set-role {wB} audit")
            emu.pomctl(cB, "engagement-open --name watch --operator me "
                           "--client Lab --authz SOW-WATCH")
            emu.pomctl(cB, "module configure recon --channels 6 --dwell 0.5")
            emu.pomctl(cB, "module start recon")
            emu.pomctl(cB, "module configure deauthwatch --interval 1")
            emu.pomctl(cB, "module start deauthwatch")
            time.sleep(3)                              # let recon settle on ch6

            # red floods the BSS with broadcast deauthentications, scope-gated
            emu.pomctl(cR, f"set-role {wR} audit")
            emu.pomctl(cR, "engagement-open --name redblue --operator me "
                           "--client Lab --authz SOW-RB")
            emu.pomctl(cR, f"scope-add allow bssid {BSSID}")
            emu.pomctl(cR, f"module configure deauth --bssid {BSSID} "
                           f"--channel 6 --count {COUNT} --interval 0.1")
            startR = emu.pomctl(cR, "module start deauth")

            # blue catches the flood over the air (poll for the durable alert)
            got = {}
            for _ in range(25):
                r = emu.pomctl(cB, "deauthwatch")
                if r.get("alerts"):
                    got = r
                    break
                time.sleep(1.5)

            # red's flood finishes; confirm it was authorized and sent
            sent = 0
            for _ in range(12):
                stt = deauth_status(cR)
                sent = stt.get("sent", 0)
                if stt.get("running") is False and sent:
                    break
                time.sleep(1)
            events = [row.get("event") for row in
                      emu.pomctl(cR, "log").get("log", [])]
            check("red's deauth flood is authorized and sent (logged)",
                  ok(startR) and sent >= COUNT and
                  "transmit.authorized" in events and
                  "deauth.start" in events,
                  f"start={startR} sent={sent} events={events}")

            alerts = got.get("alerts", [])
            a0 = alerts[0] if alerts else {}
            st = got.get("status", {})
            check("blue catches the flood over the air: a high deauth-flood for "
                  "the BSS (recon heard the frames)",
                  bool(alerts) and a0.get("kind") == "deauth-flood" and
                  a0.get("severity") == "high" and a0.get("bssid") == BSSID and
                  a0.get("broadcast") is True and a0.get("count", 0) >= 20 and
                  st.get("sweeps", 0) >= 1,
                  f"deauthwatch={got}")

            logrows = [row for row in emu.pomctl(cB, "log").get("log", [])
                       if row.get("event") == "deauthwatch.alert"]
            check("blue logs the catch as a deauthwatch.alert in its engagement",
                  any(r.get("kind") == "deauth-flood" and r.get("bssid") == BSSID
                      for r in logrows), f"log={logrows}")

            # both sides stop cleanly
            stopB = emu.pomctl(cB, "module stop deauthwatch")
            emu.pomctl(cB, "module stop recon")
            stopR = emu.pomctl(cR, "module stop deauth")
            check("both sides stop cleanly (blue's watch off, red's flood "
                  "ended)",
                  ok(stopB) and (stopB.get("module") or {}).get("running")
                  is False and ok(stopR) and
                  deauth_status(cR).get("running") is False,
                  f"stopB={stopB} stopR={stopR}")
    finally:
        if medium:
            medium.terminate()
        for name in (RED, BLUE):
            emu.stop(name)
    if not args.keep:
        import shutil
        for d in (dR, dB):
            if d.is_dir() and d.name.startswith("pomdw"):
                shutil.rmtree(d, ignore_errors=True)
    print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
          f"{time.time() - t0:.0f} s")
    return 1 if check.failed else 0


if __name__ == "__main__":
    sys.exit(main())
