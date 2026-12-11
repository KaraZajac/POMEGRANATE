#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The MANA pool-beacon, red against blue, on two running Flipper Ones.

    tests/mana_check.py [--keep]

Two emulated Flipper Ones share one air (`run --wifi-air`), joined by one medium
(scripts/wifi_air.py) that beacons nothing of its own but carries a
**named-probing** client (`--client-probe AIR-HOME`): a device looking for a
remembered network. Red, on one Flipper, raises the `mana` pool-beacon — many
SSIDs at once, each from its own locally-administered BSSID — scope-gated at the
core per SSID. Blue, on the other, surveys the air (recon) and watches it
(manawatch), and must catch red beaconing a pool:
 - mana is listed red/transmits/audit on red; manawatch is blue/no-radio/no-tx;
 - red beacons the five in-scope SSIDs and **refuses the out-of-scope one**
   (the per-SSID transmit gate, on the device);
 - the named-probing client finds and joins the AIR-HOME it was looking for
   (an associated client on red) — the Karma land, over the air;
 - blue's recon hears the whole pool (>= five SSIDs from one OUI);
 - manawatch raises one high `mana-responder` for that OUI and logs the alert.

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
POOL = ["AIR-HOME", "AIR-CAFE", "AIR-WORK", "AIR-GUEST", "AIR-HOTEL"]
DENY = "AIR-DENY"                                       # out of scope: not beaconed
PROBE = "AIR-HOME"                                      # what the client looks for
BASE_OUI = "02:00:5e"                                  # mana's base OUI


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


def mana_status(con):
    return emu.pomctl(con, "mana").get("status", {})


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    RED, BLUE = f"pommanr-{os.getpid()}", f"pommanb-{os.getpid()}"
    dR, dB = launch(RED), launch(BLUE)                 # both boot concurrently
    cR, cB = emu.Console(dR / "linux.sock"), emu.Console(dB / "linux.sock")
    medium = None
    try:
        if not (cR.ready(600) and cB.ready(600)):
            sys.exit("a guest console did not come up")
        # one medium joins both Flippers; no network of its own, just a client
        # that probes for AIR-HOME by name and will join it when offered open
        medium = emu.start_medium(RED, dR / "wifi-air.log", "-n", BLUE,
                                  "--no-beacon", "--no-clients",
                                  "--client-probe", PROBE,
                                  "--beacon-channel", "6")
        emu.ship(cR)
        emu.ship(cB)
        sR = emu.start_daemon(cR)
        sB = emu.start_daemon(cB)

        mana = next((m for m in emu.pomctl(cR, "modules").get("modules", [])
                     if m["name"] == "mana"), None)
        check("red: mana is listed (red, transmits, needs an audit radio)",
              bool(sR and ok(sR)) and mana is not None and
              mana["side"] == "red" and mana["transmits"] is True and
              mana["interfaces"] == ["audit"],
              f"mana={mana} log={emu.daemon_log(cR)}")
        mw = next((m for m in emu.pomctl(cB, "modules").get("modules", [])
                   if m["name"] == "manawatch"), None)
        check("blue: manawatch is listed (blue, owns no radio, transmits "
              "nothing)",
              bool(sB and ok(sB)) and mw is not None and mw["side"] == "blue"
              and mw["interfaces"] == [] and mw["transmits"] is False,
              f"manawatch={mw} log={emu.daemon_log(cB)}")

        wR, wB = wifi_iface(cR), wifi_iface(cB)
        if not (wR and wB):
            check("both Flippers have a Wi-Fi radio to use", False,
                  f"red={wR} blue={wB}")
            raise SystemExit
        # red: allow AIR-*, deny the one out-of-scope name, raise the pool
        emu.pomctl(cR, f"set-role {wR} audit")
        emu.pomctl(cR, "engagement-open --name mana --operator me "
                       "--client Lab --authz SOW-MANA")
        emu.pomctl(cR, "scope-add allow ssid AIR-*")
        emu.pomctl(cR, f"scope-add deny ssid {DENY}")
        emu.pomctl(cR, "module configure mana --channel 6 --ssids "
                       + ",".join(POOL + [DENY]))
        startR = emu.pomctl(cR, "module start mana")
        st = mana_status(cR)
        beaconed = {b["ssid"] for b in st.get("beaconing", [])}
        check("red raises the mana pool: the five in-scope SSIDs are beaconed, "
              "the out-of-scope one is refused (the per-SSID gate)",
              ok(startR) and st.get("running") is True
              and beaconed == set(POOL) and DENY not in beaconed
              and DENY in st.get("refused", []),
              f"start={startR} status={st} log={emu.daemon_log(cR)}")

        # the authorized transmits are logged — one per in-scope SSID, none for DENY
        txlog = [r.get("value") for r in emu.pomctl(cR, "log").get("log", [])
                 if r.get("event") == "transmit.authorized"]
        check("the core logged an authorized transmit for each in-scope SSID, "
              "never for the denied one",
              set(txlog) >= set(POOL) and DENY not in txlog, f"tx={txlog}")

        # blue surveys and watches channel 6
        emu.pomctl(cB, f"set-role {wB} audit")
        emu.pomctl(cB, "engagement-open --name watch --operator me "
                       "--client Lab --authz SOW-WATCH")
        emu.pomctl(cB, "module configure recon --channels 6 --dwell 0.5")
        emu.pomctl(cB, "module start recon")
        emu.pomctl(cB, "module configure manawatch --interval 1")
        emu.pomctl(cB, "module start manawatch")

        # the named-probing client finds and joins the AIR-HOME it wanted
        landed = []
        for _ in range(24):
            time.sleep(2)
            landed = [c for c in mana_status(cR).get("clients", [])
                      if c.get("ssid") == PROBE]
            if landed:
                break
        check("the named-probing client lands on the AIR-HOME it was looking "
              "for (Karma, over the air)",
              bool(landed), f"clients={mana_status(cR).get('clients')}")

        # blue hears the whole pool over the air (>= 5 SSIDs from one OUI)
        pool_seen = set()
        for _ in range(24):
            aps = emu.pomctl(cB, "recon").get("access_points", [])
            pool_seen = {a.get("ssid") for a in aps
                         if (a.get("bssid") or "").startswith(BASE_OUI)}
            if len(pool_seen & set(POOL)) >= 5:
                break
            time.sleep(2)
        check("blue's recon hears red's whole pool over the air (>= 5 SSIDs "
              "from one OUI)",
              len(pool_seen & set(POOL)) >= 5, f"pool_seen={sorted(pool_seen)}")

        # manawatch catches the responder
        got = {}
        for _ in range(15):
            r = emu.pomctl(cB, "manawatch")
            fs = r.get("findings", [])
            if fs and fs[0].get("kind") == "mana-responder":
                got = r
                break
            time.sleep(2)
        fs = got.get("findings", [])
        f0 = fs[0] if fs else {}
        check("blue catches red over the air: one high mana-responder for the "
              "OUI, >= 5 SSIDs",
              bool(fs) and f0.get("kind") == "mana-responder" and
              f0.get("severity") == "high" and f0.get("oui") == BASE_OUI and
              f0.get("count") >= 5 and
              (got.get("status") or {}).get("worst") == "high",
              f"manawatch={got}")

        logrows = [row for row in emu.pomctl(cB, "log").get("log", [])
                   if row.get("event") == "manawatch.alert"]
        check("blue logs the catch as a manawatch.alert in its engagement",
              any(a.get("kind") == "mana-responder" for a in got.get("alerts", []))
              and any(r.get("kind") == "mana-responder" for r in logrows),
              f"alerts={got.get('alerts')} log={logrows}")

        # both sides stop cleanly
        stopB = emu.pomctl(cB, "module stop manawatch")
        emu.pomctl(cB, "module stop recon")
        stopR = emu.pomctl(cR, "module stop mana")
        check("both sides stop cleanly (blue's watch off, red's beacons down)",
              ok(stopB) and ok(stopR)
              and mana_status(cR).get("running") is False,
              f"stopB={stopB} stopR={stopR}")
    finally:
        if medium:
            medium.terminate()
        for name in (RED, BLUE):
            emu.stop(name)
    if not args.keep:
        import shutil
        for d in (dR, dB):
            if d.is_dir() and d.name.startswith("pomman"):
                shutil.rmtree(d, ignore_errors=True)
    print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
          f"{time.time() - t0:.0f} s")
    return 1 if check.failed else 0


if __name__ == "__main__":
    sys.exit(main())
