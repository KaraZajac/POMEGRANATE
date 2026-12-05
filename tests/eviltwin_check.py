#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks the enterprise evil twin, live, on a running Flipper One.

    tests/eviltwin_check.py [--keep]

Boots FlipperOneEmu with the shared air (`run --wifi-air`) and a medium carrying
an enterprise client that does EAP-MSCHAPv2 and does not validate the server
(FlipperOneEmu `wifi_air.py --client-eap`). The device stands the twin in
software — `eviltwin` beacons the SSID as WPA2-Enterprise on the audit radio,
takes the client through association, runs 802.1X, and captures the MSCHAPv2 it
leaks:
 - `eviltwin` is listed — red, transmits, needs an audit radio;
 - the core's transmit gate refuses an out-of-scope SSID — on the device;
 - with the SSID in scope, `start` stands the AP (it runs, no crash);
 - the client authenticates against it and a credential is captured — the
   identity and a hash (never the plaintext), the finding being that the client
   did not validate the certificate; the engagement log records it.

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
OTHER = "CorpNet-OTHER"
USER = "evil-user"


def status(con):
    return (emu.pomctl(con, "module status eviltwin").get("module") or {}) \
        .get("status", {})


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true", help="keep the device afterwards")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    name = f"pometwin-{os.getpid()}"
    d, con = emu.boot(name)
    medium = None
    try:
        medium = emu.start_medium(name, d / "wifi-air.log", "--no-beacon",
                                  "--client-eap",
                                  f"{SSID}=mschapv2:{USER}:evil-pass",
                                  "--beacon-channel", "6")
        emu.ship(con)
        s0 = emu.start_daemon(con)
        mods = emu.pomctl(con, "modules")
        et = next((m for m in mods.get("modules", [])
                   if m["name"] == "eviltwin"), None)
        check("eviltwin is listed: red, transmits, needs an audit radio",
              bool(s0 and ok(s0)) and et is not None and et["side"] == "red"
              and et["transmits"] is True and et["interfaces"] == ["audit"],
              f"modules={mods} log={emu.daemon_log(con)}")

        wifi = [i["name"] for i in emu.pomctl(con, "interfaces")
                .get("interfaces", []) if i["kind"] == "wifi"]
        if wifi:
            emu.pomctl(con, f"set-role {wifi[0]} audit")
        emu.pomctl(con, "engagement-open --name etwin --operator me "
                        "--client Lab --authz SOW-ETWIN")
        emu.pomctl(con, f"scope-add allow ssid {SSID}")

        # the scope gate holds on the device: an out-of-scope SSID is refused
        emu.pomctl(con, f"module configure eviltwin --ssid {OTHER} --channel 6")
        refused = emu.pomctl(con, "module start eviltwin")
        check("an out-of-scope SSID is refused by the core's transmit gate",
              refused.get("ok") is False
              and "out of scope" in str(refused.get("error", "")),
              f"refused={refused}")

        # in scope: the twin stands up (the software AP runs)
        emu.pomctl(con, f"module configure eviltwin --ssid {SSID} --channel 6 "
                        f"--eap mschapv2")
        start = emu.pomctl(con, "module start eviltwin")
        check("with the SSID in scope, the twin stands up (the AP runs)",
              ok(start) and status(con).get("running") is True,
              f"start={start} log={emu.daemon_log(con)}")

        # the client authenticates and leaks a credential we capture
        caps = []
        for _ in range(45):
            time.sleep(2)
            caps = emu.pomctl(con, "eviltwin").get("captures", [])
            if caps:
                break
        cap = caps[0] if caps else {}
        check("the client authenticates and a credential is captured (identity "
              "+ hash, cert not validated, no plaintext)",
              bool(caps) and cap.get("username") == USER and cap.get("hash")
              and cap.get("validated_cert") is False and "password" not in cap,
              f"captures={caps} status={status(con)}")

        log = [r.get("event") for r in emu.pomctl(con, "log").get("log", [])]
        check("the engagement log records the twin and the capture",
              "eviltwin.start" in log and "eviltwin.capture" in log,
              f"events={sorted(set(log))}")

        emu.pomctl(con, "module stop eviltwin")
        print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
              f"5 checks, {int(time.time() - t0)}s")
        return 1 if check.failed else 0
    finally:
        if medium is not None:
            medium.terminate()
        emu.stop(name)
        if not args.keep and d.is_dir() and d.name.startswith("pometwin-"):
            import shutil
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
