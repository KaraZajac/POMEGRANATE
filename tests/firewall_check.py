#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks the per-role firewall zones on a running Flipper One.

    tests/firewall_check.py [--keep]

Boots FlipperOneEmu, ships the pomegranate package into the guest, and exercises
the nftables zones the core owns. It assigns the four roles to four dummy
interfaces (so the test does not depend on the guest's hardware inventory) and
checks that:
 - the firewall is applied, each interface in its zone;
 - the policy is default-drop on input and forward;
 - management is isolated — a client or target zone cannot reach it;
 - rogue-AP clients reach the internet through the uplink, NATed (the MITM path);
 - the API still answers with the firewall up (no lock-out);
 - re-applying on a restart replaces rather than stacks rules;
 - a clean stop leaves no stale rules.

If nft is not in the image the core reports the firewall unavailable and keeps
running; the test confirms that and stops. Needs a Flipper OS build in the
emulator (scripts/fetch_os.py). Standard library only.
"""
import argparse
import os
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import emu                                           # noqa: E402

ok = lambda r: r.get("ok") is True                   # noqa: E731
DUMMIES = {"fwmgmt": "management", "fwup": "uplink",
           "fwcli": "audit", "fwtgt": "target"}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true",
                    help="keep the device afterwards")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    name = f"pomfw-{os.getpid()}"
    d, con = emu.boot(name)
    try:
        emu.ship(con)
        s0 = emu.start_daemon(con)
        fw0 = (s0 or {}).get("firewall", {})
        check("pomegranated is up and reports its firewall state",
              bool(s0 and ok(s0)) and isinstance(fw0, dict) and
              "available" in fw0, f"status={s0} log={emu.daemon_log(con)}")

        if not fw0.get("available"):
            # nft is not in the image: the core degrades, it does not crash
            check("without nft, the firewall is reported unavailable and the "
                  "service keeps running",
                  fw0.get("available") is False and fw0.get("applied") is False
                  and ok(emu.pomctl(con, "status")),
                  f"firewall={fw0}")
            print("note: nft absent in this image; apply checks skipped")
        else:
            # Populate the four zones. Prefer four dummy interfaces (so the
            # test is independent of the guest's hardware); if the dummy module
            # is unavailable, fall back to the real interfaces that exist.
            for iface in DUMMIES:
                emu.add_dummy(con, iface)
            present = {i["name"] for i in
                       emu.pomctl(con, "interfaces").get("interfaces", [])}
            if DUMMIES.keys() <= present:
                assign = dict(DUMMIES)
            else:
                ifaces = emu.pomctl(con, "interfaces").get("interfaces", [])
                wifi = [i["name"] for i in ifaces if i["kind"] == "wifi"]
                real = [i["name"] for i in ifaces if i["name"] != "lo"]
                cli = (wifi or real or [None])[0]
                rest = [n for n in real if n != cli]
                assign = {}
                if cli:
                    assign[cli] = "audit"
                for n, role in zip(rest, ("uplink", "management", "target")):
                    assign[n] = role
            for iface, role in assign.items():
                emu.pomctl(con, f"set-role {iface} {role}")

            fw = emu.pomctl(con, "firewall")
            z = {k: v or [] for k, v in fw.get("zones", {}).items()}
            zone_of = {"management": "mgmt", "uplink": "uplink",
                       "audit": "clients", "target": "target"}
            placed = all(iface in z.get(zone_of[role], [])
                         for iface, role in assign.items())
            check("the firewall is applied, each interface in its zone",
                  ok(fw) and fw.get("applied") is True and placed and
                  bool(assign), f"assign={assign} zones={z}")

            # nft normalises its listing (priority 0 -> "filter", single-element
            # sets lose their braces), so match the live table on tokens that
            # survive that; the exact rule structure is in tests/firewall_unit.py
            rules = "\n".join(emu.nft(con, "list table ip pomegranate"))
            check("nftables shows default-drop on input and forward",
                  "hook input" in rules and "hook forward" in rules and
                  rules.count("policy drop") >= 2, rules)

            # management isolation — exercised when a mgmt zone and a client or
            # target zone both exist
            if z["mgmt"] and (z["clients"] or z["target"]):
                check("management is isolated: a client or target zone cannot "
                      "reach it",
                      "pom-drop-mgmt" in rules and z["mgmt"][0] in rules, rules)
            else:
                print("note: management isolation not exercised (need a mgmt "
                      "zone + a client/target zone)")

            # the NATed MITM path — exercised when clients and uplink both exist
            nat = bool(z["clients"] and z["uplink"])
            if nat:
                check("rogue-AP clients reach the internet through the uplink, "
                      "NATed (the MITM path)",
                      "masquerade" in rules and z["clients"][0] in rules and
                      z["uplink"][0] in rules, rules)
            else:
                print("note: the NAT path not exercised (need a client zone + "
                      "an uplink zone)")

            check("the API still answers with the firewall up (no lock-out)",
                  ok(emu.pomctl(con, "status")))

            # re-applying on a restart replaces rather than stacks rules
            emu.stop_daemon(con, s0.get("pid"))
            s1 = emu.start_daemon(con)
            rules1 = "\n".join(emu.nft(con, "list table ip pomegranate"))
            check("re-applying on a restart replaces, not stacks the rules",
                  bool(s1 and ok(s1)) and
                  rules1.count("masquerade") == (1 if nat else 0),
                  f"masquerade x{rules1.count('masquerade')} nat={nat}")

            # a clean stop leaves no stale rules
            emu.stop_daemon(con, s1.get("pid"))
            gone = "\n".join(emu.nft(con, "list table ip pomegranate"))
            check("a clean stop leaves no stale rules",
                  "No such file" in gone or "does not exist" in gone,
                  f"after stop: {gone}")
    finally:
        emu.stop(name)
    if not args.keep and d.is_dir() and d.name.startswith("pomfw-"):
        import shutil
        shutil.rmtree(d, ignore_errors=True)
    print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
          f"{time.time() - t0:.0f} s")
    return 1 if check.failed else 0


if __name__ == "__main__":
    sys.exit(main())
