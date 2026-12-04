#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The flagship red/blue live catch, on two running Flipper Ones.

    tests/redblue_check.py [--keep]

Two emulated Flipper Ones share one air (`run --wifi-air`), joined by one medium
(scripts/wifi_air.py) that beacons a legitimate secured network — CorpNet (WPA2)
on channel 6. Red, on one Flipper, raises an OPEN rogue access point with the
same SSID (the rogue-ap module, scope-gated at the core). Blue, on the other,
surveys the air (recon) and watches it (apwatch), and must catch red's twin over
the air:
 - rogue-ap is listed red/transmits/audit on red; apwatch is blue/no-radio/no-tx
   on blue;
 - red raises the OPEN CorpNet AP (an authorized transmit, logged);
 - blue's recon hears BOTH CorpNets over the air — the medium's WPA2 one and
   red's OPEN one, two BSSIDs with mismatched security;
 - apwatch raises one high `open-twin` finding for CorpNet and logs an
   `apwatch.alert` into blue's engagement — the catch, red against blue, over
   the air end to end.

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
SSID = "CorpNet"
MED_BSSID = "02:00:00:50:4f:4d"                        # the medium's legit WPA2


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


def rogue_status(con):
    return (emu.pomctl(con, "module status rogue-ap").get("module") or {}) \
        .get("status", {})


def corpnets(con):
    """the CorpNet access points in blue's recon picture: bssid -> security"""
    aps = emu.pomctl(con, "recon").get("access_points", [])
    return {a["bssid"]: a.get("security") for a in aps if a.get("ssid") == SSID}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    RED, BLUE = f"pomrbr-{os.getpid()}", f"pomrbb-{os.getpid()}"
    dR, dB = launch(RED), launch(BLUE)                 # both boot concurrently
    cR, cB = emu.Console(dR / "linux.sock"), emu.Console(dB / "linux.sock")
    medium = None
    try:
        if not (cR.ready(600) and cB.ready(600)):
            sys.exit("a guest console did not come up")
        # one medium joins both Flippers and beacons a legit secured CorpNet
        medium = emu.start_medium(RED, dR / "wifi-air.log", "-n", BLUE,
                                  "--no-clients", "--beacon-ssid", SSID,
                                  "--beacon-security", "wpa2",
                                  "--beacon-channel", "6")
        emu.ship(cR)
        emu.ship(cB)
        sR = emu.start_daemon(cR)
        sB = emu.start_daemon(cB)

        rogue = next((m for m in emu.pomctl(cR, "modules").get("modules", [])
                      if m["name"] == "rogue-ap"), None)
        check("red: rogue-ap is listed (red, transmits, needs an audit radio)",
              bool(sR and ok(sR)) and rogue is not None and
              rogue["side"] == "red" and rogue["transmits"] is True and
              rogue["interfaces"] == ["audit"],
              f"rogue={rogue} log={emu.daemon_log(cR)}")
        aw = next((m for m in emu.pomctl(cB, "modules").get("modules", [])
                   if m["name"] == "apwatch"), None)
        check("blue: apwatch is listed (blue, owns no radio, transmits "
              "nothing)",
              bool(sB and ok(sB)) and aw is not None and aw["side"] == "blue"
              and aw["interfaces"] == [] and aw["transmits"] is False,
              f"apwatch={aw} log={emu.daemon_log(cB)}")

        wR, wB = wifi_iface(cR), wifi_iface(cB)
        if not (wR and wB):
            check("both Flippers have a Wi-Fi radio to use", False,
                  f"red={wR} blue={wB}")
        else:
            # red raises the OPEN twin of CorpNet, scope-gated at the core
            emu.pomctl(cR, f"set-role {wR} audit")
            emu.pomctl(cR, "engagement-open --name redblue --operator me "
                           "--client Lab --authz SOW-RB")
            emu.pomctl(cR, f"scope-add allow ssid {SSID}")
            emu.pomctl(cR, f"module configure rogue-ap --ssid {SSID} "
                           f"--channel 6")
            startR = emu.pomctl(cR, "module start rogue-ap")
            rst = (startR.get("module") or {}).get("status", {})
            check("red raises the OPEN rogue AP for CorpNet (an access point "
                  "on the chip)",
                  ok(startR) and rst.get("running") is True and
                  rst.get("security") == "open",
                  f"start={startR} log={emu.daemon_log(cR)}")

            # blue surveys and watches channel 6
            emu.pomctl(cB, f"set-role {wB} audit")
            emu.pomctl(cB, "engagement-open --name watch --operator me "
                           "--client Lab --authz SOW-WATCH")
            emu.pomctl(cB, "module configure recon --channels 6 --dwell 0.5")
            emu.pomctl(cB, "module start recon")
            emu.pomctl(cB, "module configure apwatch --interval 1")
            emu.pomctl(cB, "module start apwatch")

            # blue hears both CorpNets over the air: the medium's WPA2, red's OPEN
            nets = {}
            for _ in range(24):
                time.sleep(2)
                nets = corpnets(cB)
                secs = set(nets.values())
                if len(nets) >= 2 and "open" in secs and "wpa2" in secs:
                    break
            secs = set(nets.values())
            check("blue's recon hears both CorpNets over the air: the medium's "
                  "WPA2 and red's OPEN twin (two BSSIDs, mismatched security)",
                  len(nets) >= 2 and "open" in secs and "wpa2" in secs and
                  MED_BSSID in nets, f"corpnets={nets}")

            # apwatch catches the twin
            got = {}
            for _ in range(15):
                r = emu.pomctl(cB, "apwatch")
                fs = r.get("findings", [])
                if fs and fs[0].get("kind") == "open-twin":
                    got = r
                    break
                time.sleep(2)
            fs = got.get("findings", [])
            f0 = fs[0] if fs else {}
            check("blue catches red's twin over the air: one high open-twin "
                  "for CorpNet",
                  bool(fs) and f0.get("kind") == "open-twin" and
                  f0.get("severity") == "high" and f0.get("ssid") == SSID and
                  len(f0.get("bssids", [])) >= 2 and
                  (got.get("status") or {}).get("worst") == "high",
                  f"apwatch={got}")

            alerts = got.get("alerts", [])
            logrows = [row for row in emu.pomctl(cB, "log").get("log", [])
                       if row.get("event") == "apwatch.alert"]
            check("blue logs the catch as an apwatch.alert in its engagement",
                  any(a.get("kind") == "open-twin" for a in alerts) and
                  any(r.get("kind") == "open-twin" and r.get("ssid") == SSID
                      for r in logrows), f"alerts={alerts} log={logrows}")

            # both sides stop cleanly
            stopB = emu.pomctl(cB, "module stop apwatch")
            emu.pomctl(cB, "module stop recon")
            stopR = emu.pomctl(cR, "module stop rogue-ap")
            check("both sides stop cleanly (blue's watch off, red's AP down)",
                  ok(stopB) and (stopB.get("module") or {}).get("running")
                  is False and ok(stopR) and
                  rogue_status(cR).get("running") is False,
                  f"stopB={stopB} stopR={stopR}")
    finally:
        if medium:
            medium.terminate()
        for name in (RED, BLUE):
            emu.stop(name)
    if not args.keep:
        import shutil
        for d in (dR, dB):
            if d.is_dir() and d.name.startswith("pomrb"):
                shutil.rmtree(d, ignore_errors=True)
    print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
          f"{time.time() - t0:.0f} s")
    return 1 if check.failed else 0


if __name__ == "__main__":
    sys.exit(main())
