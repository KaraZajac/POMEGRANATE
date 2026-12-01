#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks the engagement and its scope on a running Flipper One.

    tests/scope_check.py [--keep]

Boots FlipperOneEmu, ships the pomegranate package into the guest, and drives
the engagement/scope API over pomctl:
 - with no engagement, a scope check is refused;
 - opening an engagement records its identity; it cannot transmit yet (the
   allow-scope is empty);
 - scope rules decide correctly — an SSID pattern and a BSSID OUI are allowed,
   a CIDR is allowed, and a deny rule wins over an allowing OUI; anything the
   allow-list does not match is out (fail-closed);
 - once there is an authorization reference and a non-empty allow-scope, the
   engagement may transmit;
 - the opening and every scope edit are in the append-only log;
 - the engagement and its scope persist across a restart of the service, and
   closing it clears the active engagement.

Needs a Flipper OS build in the emulator (scripts/fetch_os.py). Standard
library only.
"""
import argparse
import os
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import emu                                           # noqa: E402

ok = lambda r: r.get("ok") is True                   # noqa: E731


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true",
                    help="keep the device afterwards")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    name = f"pomscope-{os.getpid()}"
    d, con = emu.boot(name)
    try:
        emu.ship(con)
        s0 = emu.start_daemon(con)
        check("pomegranated is up for the engagement checks",
              bool(s0 and ok(s0)), f"status={s0} log={emu.daemon_log(con)}")

        # 1. with no engagement, there is nothing in scope and a check is
        #    refused
        e_none = emu.pomctl(con, "engagement")
        chk0 = emu.pomctl(con, "scope-check ssid Corp")
        check("with no engagement: none is active and a scope check is refused",
              ok(e_none) and e_none.get("engagement") is None and
              not ok(chk0), f"engagement={e_none} check={chk0}")

        # 2. open an engagement; its identity is recorded; it cannot transmit
        #    yet (empty allow-scope) and nothing is in scope (fail-closed)
        opened = emu.pomctl(
            con, "engagement-open --name 'Acme Audit' --operator kara "
                 "--client Acme --authz SOW-7")
        shown = emu.pomctl(con, "engagement")
        eng = shown.get("engagement") or {}
        before = emu.pomctl(con, "scope-check ssid Corp-Guest")
        check("an engagement opens with its identity, cannot transmit yet "
              "(empty allow), and matches nothing (fail-closed)",
              ok(opened) and eng.get("authorization") == "SOW-7" and
              eng.get("operator") == "kara" and
              shown.get("can_transmit") is False and
              ok(before) and before.get("in_scope") is False,
              f"opened={opened} shown={shown} before={before}")

        # 3. scope rules: add allow (ssid pattern, bssid OUI, net CIDR) and a
        #    deny (a specific bssid); the decisions must follow deny-wins /
        #    fail-closed
        for spec in ("allow ssid Corp-*", "allow bssid 02:aa:bb",
                     "allow net 10.0.0.0/8", "deny bssid 02:aa:bb:cc:dd:ee"):
            emu.pomctl(con, f"scope-add {spec}")
        d_ssid_in = emu.pomctl(con, "scope-check ssid Corp-Guest")
        d_ssid_out = emu.pomctl(con, "scope-check ssid Home")
        d_oui_in = emu.pomctl(con, "scope-check bssid 02:aa:bb:11:22:33")
        d_deny = emu.pomctl(con, "scope-check bssid 02:aa:bb:cc:dd:ee")
        d_net_in = emu.pomctl(con, "scope-check net 10.1.2.3")
        d_net_out = emu.pomctl(con, "scope-check net 192.168.1.1")
        check("scope decides correctly: SSID pattern and BSSID OUI and CIDR "
              "allow; a deny rule wins; unmatched is out",
              d_ssid_in.get("in_scope") is True and
              d_ssid_out.get("in_scope") is False and
              d_oui_in.get("in_scope") is True and
              d_deny.get("in_scope") is False and
              d_net_in.get("in_scope") is True and
              d_net_out.get("in_scope") is False,
              f"ssid_in={d_ssid_in} ssid_out={d_ssid_out} oui={d_oui_in} "
              f"deny={d_deny} net_in={d_net_in} net_out={d_net_out}")

        # 4. with authorization and a non-empty allow-scope, it may transmit
        can = emu.pomctl(con, "engagement")
        check("with an authorization reference and a non-empty allow-scope, "
              "the engagement may transmit",
              can.get("can_transmit") is True, f"engagement={can}")

        # 5. the opening and the scope edits are in the append-only log
        log = emu.pomctl(con, "log")
        events = [r.get("event") for r in log.get("log", [])]
        check("the opening and every scope edit are in the engagement log",
              events.count("engagement.opened") == 1 and
              events.count("scope.add") == 4, f"events={events}")

        # 6. the engagement and its scope persist across a restart
        pid0 = s0.get("pid")
        emu.stop_daemon(con, pid0)
        s1 = emu.start_daemon(con)
        after = emu.pomctl(con, "engagement")
        aeng = after.get("engagement") or {}
        persisted = (aeng.get("id") == eng.get("id") and
                     after.get("can_transmit") is True)
        recheck = emu.pomctl(con, "scope-check bssid 02:aa:bb:cc:dd:ee")
        check("the engagement and its scope persist across a restart of the "
              "service",
              bool(s1 and s1.get("pid") != pid0) and persisted and
              recheck.get("in_scope") is False,
              f"id0={eng.get('id')} id1={aeng.get('id')} "
              f"can={after.get('can_transmit')} recheck={recheck}")

        # 7. closing clears the active engagement
        closed = emu.pomctl(con, "engagement-close")
        gone = emu.pomctl(con, "engagement")
        check("closing the engagement clears the active engagement",
              ok(closed) and gone.get("engagement") is None,
              f"closed={closed} gone={gone}")
    finally:
        emu.stop(name)
    if not args.keep and d.is_dir() and d.name.startswith("pomscope-"):
        import shutil
        shutil.rmtree(d, ignore_errors=True)
    print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
          f"{time.time() - t0:.0f} s")
    return 1 if check.failed else 0


if __name__ == "__main__":
    sys.exit(main())
