#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks POMEGRANATE's installer on a running Flipper One.

    tests/install_check.py [--keep]

Boots FlipperOneEmu, ships this repository into the guest and runs
packaging/install.sh for real — the installed path, not the checkout shims the
other checks use. It then proves the service runs the way it will ship:
 - install.sh enables and starts the systemd service;
 - `systemctl is-active pomegranate` is active, and the installed /usr/local/bin
   pomctl (on PATH) answers `status` over the default socket;
 - the API socket and the state directory are where the unit declares them;
 - the service survives a `systemctl restart` (it is a managed service, not a
   one-shot);
 - `install.sh --uninstall` stops it, removes the launchers and unit, and the
   service is no longer active.

Needs a Flipper OS build in the emulator (scripts/fetch_os.py). Standard
library only; boots one guest, torn down afterwards unless you pass --keep.
"""
import argparse
import json
import os
import pathlib
import shutil
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import emu                                           # noqa: E402

REPO = "/tmp/pomrepo"                                # the repo, as shipped in-guest
INSTALL = f"{REPO}/packaging/install.sh"
PCTL = "/usr/local/bin/pomctl"                       # the INSTALLED launcher
SOCK = "/run/pomegranate/api.sock"
STATE = "/var/lib/pomegranate"


def ship_repo(con):
    """ship the pieces install.sh needs (package, apps, packaging) under /tmp/pomrepo."""
    for sub in ("pomegranate", "apps", "packaging"):
        emu.push_tree(con, emu.REPO / sub, REPO)


def installed_status(con, tries=25):
    """poll the installed pomctl for a healthy status; return the parsed reply."""
    for _ in range(tries):
        out = con.run(f"sudo {PCTL} --json status 2>/dev/null", 20) or []
        for line in out:
            line = line.strip()
            if line.startswith("{"):
                try:
                    r = json.loads(line)
                    if r.get("ok"):
                        return r
                except ValueError:
                    pass
        time.sleep(1)
    return {"ok": False}


def is_active(con):
    out = con.run("systemctl is-active pomegranate 2>/dev/null", 15) or []
    return (out[-1].strip() if out else "")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true", help="keep the device afterwards")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    name = f"pominst-{os.getpid()}"
    d, con = emu.boot(name, flags=())
    try:
        ship_repo(con)

        # 1. the installer runs and reports it enabled + started the service
        out = con.run(f"sudo sh {INSTALL} 2>&1", 120) or []
        joined = " / ".join(out)
        check("install.sh installs, enables and starts the service",
              any("enabled and started" in x for x in out),
              f"out={joined}")

        # 2. systemd reports the service active, and the installed pomctl answers
        act = is_active(con)
        s = installed_status(con)
        check("systemctl reports pomegranate active and the installed "
              "/usr/local/bin/pomctl answers status",
              act == "active" and s.get("ok") and bool(s.get("version")),
              f"is-active={act} status={s}")

        # 3. pomctl on PATH is the installed launcher
        which = con.run("command -v pomctl 2>/dev/null", 15) or []
        check("pomctl on PATH is the installed launcher",
              any(x.strip() == PCTL for x in which), f"which={which}")

        # 4. the socket and state directory are where the unit declares them
        probe = con.run(f"test -S {SOCK} && echo SOCK; test -d {STATE} && echo STATE",
                        15) or []
        check("the API socket and the state directory are in place",
              "SOCK" in probe and "STATE" in probe, f"probe={probe}")

        # 5. it is a managed service: it comes back after a restart
        con.run("sudo systemctl restart pomegranate", 30)
        s2 = installed_status(con)
        check("the service survives a systemctl restart",
              is_active(con) == "active" and s2.get("ok"),
              f"is-active={is_active(con)} status={s2}")

        # 6. uninstall stops it, removes the launchers and unit, deactivates it
        un = con.run(f"sudo sh {INSTALL} --uninstall 2>&1", 60) or []
        gone = con.run("command -v pomctl >/dev/null 2>&1 || echo NOPCTL; "
                       "test -e /etc/systemd/system/pomegranate.service "
                       "|| echo NOUNIT", 15) or []
        check("uninstall deactivates the service and removes launchers + unit",
              is_active(con) != "active"
              and "NOPCTL" in gone and "NOUNIT" in gone,
              f"is-active={is_active(con)} gone={gone} un={' / '.join(un)}")

        dt = int(time.time() - t0)
        print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
              f"6 checks, {dt}s")
        return 1 if check.failed else 0
    finally:
        emu.stop(name)
        if not args.keep and d.is_dir() and d.name.startswith("pominst-"):
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
