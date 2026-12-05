#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the inline bridge (no emulator, no root).

    tests/bridge_unit.py

The inline bridge builds a transparent two-port bridge for 802.1X / NAC-bypass.
These checks cover the pure `ip` command plan (a bridge forwarding EAPOL, both
ports enslaved and up, no address of its own), the teardown, the FDB parse that
learns the victim's MAC, and — crucially — that `start` refuses before it ever
touches `ip`: with no ports, with the same port twice, with no target net, with
no engagement, and with a net out of scope (the core's transmit gate, fail-
closed). The success path creates a real bridge, so it is the on-device check,
not here. Standard library only.
"""
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import bridge                        # noqa: E402
from pomegranate import daemon as dmod                # noqa: E402
from pomegranate.module import ModuleError            # noqa: E402


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


def refused(m):
    """call start() and report whether it raised ModuleError (no ip run)."""
    try:
        m.start()
        return False
    except ModuleError:
        return True


def main():
    c = Checks()

    # 1. the plan: a transparent EAPOL-forwarding bridge, no address
    cmds = bridge.plan("end0", "end1", "pombr0")
    c("plan builds a bridge forwarding EAPOL, both ports enslaved and up, no IP",
      cmds[0] == ["ip", "link", "add", "name", "pombr0", "type", "bridge",
                  "group_fwd_mask", "8"]
      and ["ip", "link", "set", "end0", "master", "pombr0"] in cmds
      and ["ip", "link", "set", "end1", "master", "pombr0"] in cmds
      and ["ip", "link", "set", "pombr0", "up"] in cmds
      and not any("addr" in x for x in cmds), f"cmds={cmds}")

    # 2. the teardown frees the ports and deletes the bridge
    t = bridge.teardown("end0", "end1", "pombr0")
    c("teardown frees both ports and deletes the bridge",
      ["ip", "link", "set", "end0", "nomaster", ] in t
      and ["ip", "link", "set", "end1", "nomaster"] in t
      and ["ip", "link", "del", "pombr0"] in t, f"t={t}")

    # 3. the FDB parse returns the DYNAMIC victim MAC only — not the port's own
    #    local/permanent address, not the other port, not the all-zero entry
    fdb = ["33:33:00:00:00:01 dev end0 self permanent",
           "1e:27:e8:40:72:69 dev end1 vlan 1 master pombr0 permanent",  # own
           "1e:27:e8:40:72:69 dev end1 self permanent",                 # own
           "AA:BB:CC:DD:EE:FF dev end1 master pombr0",                  # learnt
           "00:00:00:00:00:00 dev end1 permanent",
           "11:22:33:44:55:66 dev end0 master pombr0"]
    c("parse_fdb returns the dynamically learnt victim MAC only",
      bridge.parse_fdb(fdb, "end1") == ["aa:bb:cc:dd:ee:ff"],
      f"macs={bridge.parse_fdb(fdb, 'end1')}")

    # 4. the module declares itself a transmitting red module
    with tempfile.TemporaryDirectory() as tmp:
        d = dmod.Daemon(sock=str(pathlib.Path(tmp) / "s.sock"), state_dir=tmp)
        m = d._modules["inline-bridge"]
        desc = m.describe()
        c("inline-bridge declares itself red, no fixed roles, transmits",
          desc["name"] == "inline-bridge" and desc["side"] == "red"
          and desc["interfaces"] == [] and desc["transmits"] is True,
          f"desc={desc}")

        # 5. start refuses on bad configuration (before touching ip)
        m.configure(net="10.0.0.0/24")               # no ports
        no_ports = refused(m)
        m.configure(wall="end0", victim="end0")      # same port
        same = refused(m)
        m2 = d._modules["inline-bridge"]
        m2.configure(wall="end0", victim="end1", bridge="pombr0", net=None)
        m2._net = None                               # no net
        no_net = refused(m2)
        c("start refuses with no ports, the same port twice, or no target net",
          no_ports and same and no_net and not m.running())

        # 6. the transmit gate: refused with no engagement
        m2.configure(net="10.0.0.0/24")
        no_eng = refused(m2)
        c("start refuses with no engagement (the core's transmit gate)",
          no_eng and not m2.running())

        # 7. the transmit gate: refused when the net is out of scope
        d.handle({"op": "engagement.open", "name": "job",
                  "authorization": "SOW-1"}, authenticated=True)
        d.handle({"op": "scope.add", "list": "allow", "kind": "net",
                  "value": "10.0.0.0/24"}, authenticated=True)
        m2.configure(net="192.168.0.0/24")           # not in the allow-scope
        oos = refused(m2)
        c("start refuses when the target net is out of scope",
          oos and not m2.running())

        # 8. the core serves `bridge` as an open read op; the module is listed
        b = d.handle({"op": "bridge"}, authenticated=False)
        mods = {x["name"] for x in
                d.handle({"op": "modules"}, authenticated=False).get("modules", [])}
        c("the core serves `bridge` (open) and lists inline-bridge",
          b.get("ok") and b.get("status", {}).get("up") is False
          and "inline-bridge" in mods, f"b={b} listed={'inline-bridge' in mods}")

    n = 8
    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed, {n} checks")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
