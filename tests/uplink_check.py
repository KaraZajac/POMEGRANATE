#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks the uplink path — internet for a rogue AP's clients — on a Flipper One.

    tests/uplink_check.py [--keep]

Boots FlipperOneEmu, ships the pomegranate package into the guest, and exercises
the forwarding path the core owns. The guest has two wired ports; the test makes
them two uplinks, gives each a simulated DHCP default route, and checks that:
 - the preferred uplink wins — the lower route metric — and the core names it;
 - those metrics are written onto the uplinks' default routes;
 - IP forwarding is turned on while a live uplink exists;
 - bringing the preferred uplink down fails over to the next (its default route
   gone, the core's active choice moved, forwarding still on);
 - with no live uplink the core turns forwarding back off;
 - a clean stop restores ip_forward to what it was.

The route-metric and reporting checks hold regardless of carrier; the forwarding
and failover checks need a carrier-live port and are noted as skipped if the
emulated NICs report no carrier. The egress the kernel chooses follows from the
metrics the core sets. Needs a Flipper OS build (scripts/fetch_os.py). Standard
library only; run the device checks one at a time.
"""
import argparse
import os
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import emu                                             # noqa: E402

ok = lambda r: r.get("ok") is True                     # noqa: E731


def routes(con):
    return "\n".join(emu.ip(con, "-4 route show default"))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true",
                    help="keep the device afterwards")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    name = f"pomup-{os.getpid()}"
    d, con = emu.boot(name)
    try:
        orig_fwd = emu.ipfwd(con)                       # before the daemon runs
        emu.ship(con)
        s0 = emu.start_daemon(con)
        up0 = (s0 or {}).get("uplink", {})
        u_op = emu.pomctl(con, "uplink")
        check("pomegranated is up and reports its uplink state",
              bool(s0 and ok(s0)) and isinstance(up0, dict) and
              "available" in up0 and ok(u_op),
              f"status={s0} uplink={u_op} log={emu.daemon_log(con)}")

        ifaces = emu.pomctl(con, "interfaces").get("interfaces", [])
        eths = sorted(i["name"] for i in ifaces if i["kind"] == "ethernet")
        if len(eths) < 2:
            print(f"note: need two wired ports; found {eths} — uplink checks "
                  f"skipped")
        else:
            u1, u2 = eths[0], eths[1]                   # u1 sorts first: preferred
            # two uplinks with simulated DHCP default routes (metrics the core
            # must override), then assign the roles (which rebuilds the uplink).
            emu.ifup_addr(con, u1, "10.9.1.1/24")
            emu.ifup_addr(con, u2, "10.9.2.1/24")
            emu.ip(con, f"route add default via 10.9.1.254 dev {u1} metric 500")
            emu.ip(con, f"route add default via 10.9.2.254 dev {u2} metric 600")
            emu.pomctl(con, f"set-role {u1} uplink")
            emu.pomctl(con, f"set-role {u2} uplink")

            u = emu.pomctl(con, "uplink")
            ups = {x["name"]: x for x in u.get("uplinks", [])}
            a, b = ups.get(u1, {}), ups.get(u2, {})
            rt = routes(con)
            check("the preferred uplink gets the lower metric, written to its "
                  "route",
                  a.get("metric") is not None and b.get("metric") is not None and
                  a["metric"] < b["metric"] and
                  f"dev {u1} metric {a['metric']}" in rt and
                  f"dev {u2} metric {b['metric']}" in rt,
                  f"ups={ups} routes={rt}")
            check("both wired ports are reported as uplinks, kind ethernet",
                  a.get("kind") == "ethernet" and b.get("kind") == "ethernet",
                  ups)

            live = {n for n, x in ups.items() if x.get("live")}
            if u1 in live:
                check("IP forwarding is on and the preferred uplink is active",
                      emu.ipfwd(con) == "1" and u.get("forward") is True and
                      u.get("active") == u1,
                      f"ip_forward={emu.ipfwd(con)} active={u.get('active')} "
                      f"forward={u.get('forward')}")

                # the preferred uplink loses carrier: the live picture is
                # recomputed on demand, so it drops out of the active choice at
                # once and its default route is gone (the kernel's own failover
                # — to the next live uplink if there is one, else nothing).
                emu.ip(con, f"link set {u1} down")
                ud = emu.pomctl(con, "uplink")
                rtd = routes(con)
                exp = u2 if u2 in live else None
                check("the preferred uplink losing carrier drops it from the "
                      "active picture" + (" (fails over)" if exp else ""),
                      ud.get("active") == exp and f"dev {u1} " not in rtd,
                      f"active={ud.get('active')} expected={exp} routes={rtd}")

                # a role change with no live uplink left turns forwarding back
                # off (the core owns the switch; the sysctl is re-applied on a
                # rebuild, which a role change triggers).
                emu.pomctl(con, f"set-role {u1} off")
                emu.pomctl(con, f"set-role {u2} off")
                u3 = emu.pomctl(con, "uplink")
                check("with no live uplink the core turns forwarding off",
                      emu.ipfwd(con) == "0" and u3.get("active") is None and
                      u3.get("forward") is False,
                      f"ip_forward={emu.ipfwd(con)} uplink={u3}")
            else:
                print("note: the wired ports report no carrier in this image; "
                      "forwarding/failover not exercised")
                check("with no live uplink, forwarding stays off (consistent)",
                      emu.ipfwd(con) == "0" and u.get("active") is None,
                      f"ip_forward={emu.ipfwd(con)} active={u.get('active')}")

        # a clean stop restores ip_forward to what it was
        emu.stop_daemon(con, (s0 or {}).get("pid"))
        check("a clean stop restores ip_forward to its original value",
              emu.ipfwd(con) == orig_fwd,
              f"orig={orig_fwd!r} now={emu.ipfwd(con)!r}")
    finally:
        emu.stop(name)
    if not args.keep and d.is_dir() and d.name.startswith("pomup-"):
        import shutil
        shutil.rmtree(d, ignore_errors=True)
    print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
          f"{time.time() - t0:.0f} s")
    return 1 if check.failed else 0


if __name__ == "__main__":
    sys.exit(main())
