#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks the enterprise evil twin on a running Flipper One.

    tests/eviltwin_check.py [--keep]

Boots FlipperOneEmu, ships the pomegranate package into the guest, and drives
the `eviltwin` module over the API. Standing a live 802.1X/EAP server needs an
authenticator the image does not carry (hostapd), and the emulator's clients
speak no EAP, so this proves what can be proven on the device:
 - `eviltwin` is listed — red, transmits, needs an audit radio;
 - the core's transmit gate refuses an out-of-scope SSID — on the device;
 - with the SSID in scope, `start` reports that standing the 802.1X/EAP server
   is the next increment, gracefully (the daemon stays healthy; the engine is
   ready) rather than crashing;
 - the EAP/MSCHAPv2 credential engine runs on the device and reproduces RFC
   2759's challenge — a captured response being the cert-not-validated finding.

Needs a Flipper OS build (scripts/fetch_os.py). Standard library only.
"""
import argparse
import os
import pathlib
import re
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import emu                                               # noqa: E402

ok = lambda r: r.get("ok") is True                       # noqa: E731
SSID = "CorpWiFi"
OTHER = "CorpNet-OTHER"

# the EAP/MSCHAPv2 engine, exercised on the device against RFC 2759's vector:
# feed the collector an identity then an MSCHAPv2 response, and read back the
# challenge hash and the finding.
PROBE = f'''
import sys
sys.path.insert(0, "{emu.OPT}")
from pomegranate import eap
AUTH = bytes.fromhex("5B5D7C7D7B3F2F3E3C2C602132262628")
PEER = bytes.fromhex("21402324255E262A28295F2B3A337C7E")
NTRESP = bytes.fromhex("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF")
try:
    col = eap.EapCollector(AUTH, "CorpWiFi")
    col.feed(eap.build_eap_identity("User"))
    rec = col.feed(eap.build_mschap_response(PEER, NTRESP, "User"))
    print("RESULT", "chal", rec["challenge"], "user", rec["username"],
          "validated", rec["validated_cert"])
except Exception as e:
    print("RESULT error", type(e).__name__, e)
'''


def status(con):
    return (emu.pomctl(con, "module status eviltwin").get("module") or {}) \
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
    name = f"pometwin-{os.getpid()}"
    d, con = emu.boot(name)
    try:
        emu.ship(con)
        s0 = emu.start_daemon(con)
        mods = emu.pomctl(con, "modules")
        et = next((m for m in mods.get("modules", [])
                   if m["name"] == "eviltwin"), None)
        check("eviltwin is listed: red, transmits, needs an audit radio",
              bool(s0 and ok(s0)) and et is not None and et["side"] == "red" and
              et["transmits"] is True and et["interfaces"] == ["audit"],
              f"modules={mods} log={emu.daemon_log(con)}")

        ifaces = emu.pomctl(con, "interfaces").get("interfaces", [])
        wifi = [i["name"] for i in ifaces if i["kind"] == "wifi"]
        if wifi:
            emu.pomctl(con, f"set-role {wifi[0]} audit")
        emu.pomctl(con, "engagement-open --name etwin --operator me "
                        "--client Lab --authz SOW-ETWIN")
        emu.pomctl(con, f"scope-add allow ssid {SSID}")

        # the scope gate holds on the device: an out-of-scope SSID is refused
        emu.pomctl(con, f"module configure eviltwin --ssid {OTHER} --channel 1")
        refused = emu.pomctl(con, "module start eviltwin")
        check("an out-of-scope SSID is refused by the core's transmit gate",
              refused.get("ok") is False and
              "out of scope" in str(refused.get("error", "")), f"refused={refused}")

        # in scope: start reports the EAP server is the next increment, cleanly
        emu.pomctl(con, f"module configure eviltwin --ssid {SSID} --channel 1")
        pend = emu.pomctl(con, "module start eviltwin")
        healthy = ok(emu.pomctl(con, "status"))
        check("with the SSID in scope, start reports the 802.1X/EAP server is "
              "pending (graceful; the daemon stays healthy)",
              pend.get("ok") is False and healthy and
              ("credential engine" in str(pend.get("error", "")) or
               "authenticator" in str(pend.get("error", ""))),
              f"pend={pend} healthy={healthy}")

        # the EAP/MSCHAPv2 engine runs on the device and matches RFC 2759
        emu.ship_text(con, PROBE, "eapprobe.py")
        out = " ".join(con.run(f"sudo env PYTHONPATH={emu.OPT} python3 "
                               f"/tmp/eapprobe.py 2>&1", 30) or [])
        m = re.search(r"RESULT chal (\S+) user (\S+) validated (\S+)", out)
        check("the EAP/MSCHAPv2 engine runs on the device and reproduces the "
              "RFC 2759 challenge (a response is the cert-not-validated finding)",
              bool(m) and m.group(1) == "d02e4386bce91226" and
              m.group(2) == "User" and m.group(3) == "False",
              f"probe out: {out}")
    finally:
        emu.stop(name)
    if not args.keep and d.is_dir() and d.name.startswith("pometwin-"):
        import shutil
        shutil.rmtree(d, ignore_errors=True)
    print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
          f"{time.time() - t0:.0f} s")
    return 1 if check.failed else 0


if __name__ == "__main__":
    sys.exit(main())
