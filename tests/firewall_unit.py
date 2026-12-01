#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the firewall zones (no emulator).

    tests/firewall_unit.py

Covers the role -> zone mapping and the nftables ruleset the core generates:
default-drop, the NATed MITM path (CLIENTS -> UPLINK), the management isolation
(CLIENTS / TARGET -> MGMT dropped), the atomic self-replacing table, and that no
rule for an empty zone is ever emitted. Standard library only; well under a
second (it does not run nft).
"""
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import firewall as fw                # noqa: E402
from pomegranate import roles as roles_mod            # noqa: E402


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


def main():
    c = Checks()

    # 1. role -> zone mapping, through zones_from (discovery stubbed)
    names = ["lo", "end0", "end1", "wlan0", "wwan0"]
    fw.interfaces.discover = lambda: [{"name": n} for n in names]
    with tempfile.TemporaryDirectory() as d:
        r = roles_mod.Roles(d)
        r.set("end0", roles_mod.MANAGEMENT)
        r.set("end1", roles_mod.UPLINK)
        r.set("wlan0", roles_mod.AUDIT)
        r.set("wwan0", roles_mod.OFF)
        z = fw.zones_from(d)
    c("roles map to zones: management/uplink/audit; off and lo take none",
      z["mgmt"] == ["end0"] and z["uplink"] == ["end1"] and
      z["clients"] == ["wlan0"] and z["target"] == [],
      f"zones={z}")

    # 2. a full ruleset: NAT path, management isolation, atomic replace
    full = fw.ruleset({"mgmt": ["end0"], "uplink": ["end1"],
                       "clients": ["wlan0"], "target": ["end2"]})
    c("default-drop input and forward",
      "hook input priority 0; policy drop" in full and
      "hook forward priority 0; policy drop" in full, full)
    c("the MITM path is accepted and NATed (CLIENTS -> UPLINK)",
      'iifname { "wlan0" } oifname { "end1" } accept' in full and
      'iifname { "wlan0" } oifname { "end1" } masquerade' in full, full)
    c("management is isolated from client and target zones",
      'iifname { "wlan0", "end2" } oifname { "end0" } '
      'log prefix "pom-drop-mgmt " drop' in full, full)
    c("management input is accepted (the API and SSH live there)",
      'iifname { "end0" } accept' in full, full)
    c("the table replaces itself atomically (add then delete then recreate)",
      full.startswith(f"table ip {fw.TABLE}\ndelete table ip {fw.TABLE}\n"),
      full[:80])

    # 3. only CLIENTS + UPLINK: NAT path present, no isolation rule
    cu = fw.ruleset({"mgmt": [], "uplink": ["end0"], "clients": ["wlan0"],
                     "target": []})
    c("with no management zone: the NAT path is present, no isolation rule",
      "masquerade" in cu and "pom-drop-mgmt" not in cu, cu)

    # 4. nothing assigned: a valid default-drop ruleset, no NAT, no empty sets
    empty = fw.ruleset({"mgmt": [], "uplink": [], "clients": [], "target": []})
    c("with nothing assigned: default-drop, no NAT chain, still valid",
      "policy drop" in empty and "masquerade" not in empty and
      "postrouting" not in empty, empty)

    # 5. an empty interface set is never emitted (would be an nft syntax error)
    c("no empty interface set is ever emitted, in any ruleset",
      all("{ }" not in s and "{  }" not in s for s in (full, cu, empty)))

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
