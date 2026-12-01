#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks POMEGRANATE's core service on a running Flipper One.

    tests/core_check.py [--keep]

Boots FlipperOneEmu (set $POMEGRANATE_EMU, or have the emulator checkout beside
this repo), ships the pomegranate package into the guest, and drives it over
the console:
 - pomegranated starts in the emulated device and its Unix-socket API answers;
 - it discovers the device's real interfaces and classifies them (loopback, the
   MT7921 Wi-Fi radio, a wired port);
 - a role assignment takes effect (the Wi-Fi radio becomes the audit radio and
   its link comes up) and is reported back;
 - the assignment persists across a restart of the service;
 - the model refuses a role on loopback and an unknown role (fail-closed).

Needs a Flipper OS build in the emulator (scripts/fetch_os.py). Standard
library only.
"""
import argparse
import json
import os
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import emu                                           # noqa: E402

OPT = "/opt"
STATE = "/var/lib/pomegranate"
SOCK = "/run/pomegranate/api.sock"
PY = f"sudo env PYTHONPATH={OPT} python3"
DAEMON = (f"sudo setsid env PYTHONPATH={OPT} python3 -m pomegranate "
          f"--sock {SOCK} --state-dir {STATE}")


def pomctl(con, args, timeout=30):
    out = con.run(f"{PY} -m pomegranate.cli --sock {SOCK} --json {args}",
                  timeout) or []
    for line in out:
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line)
            except ValueError:
                pass
    return {"ok": False, "_raw": " | ".join(out)}


def daemon_log(con):
    return " / ".join(con.run("tail -n 5 /tmp/pomd.log 2>/dev/null", 15) or [])


def start_daemon(con):
    con.run(f"sudo rm -f {SOCK}; {DAEMON} </dev/null >/tmp/pomd.log 2>&1 & "
            f"echo up", 20)
    for _ in range(30):
        time.sleep(1)
        r = pomctl(con, "status")
        if r.get("ok"):
            return r
    return None


def stop_daemon(con, pid):
    con.run(f"sudo kill {pid} 2>/dev/null; sleep 1; echo done", 20)


def role_of(resp, name):
    return next((i["role"] for i in resp.get("interfaces", [])
                 if i["name"] == name), None)


def up_of(resp, name):
    return next((i["up"] for i in resp.get("interfaces", [])
                 if i["name"] == name), None)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true",
                    help="keep the device afterwards")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    name = f"pomcore-{os.getpid()}"
    d, con = emu.boot(name)
    try:
        emu.push_tree(con, emu.REPO / "pomegranate", OPT)
        imported = con.run(f"{PY} -c 'import pomegranate; "
                           f"print(pomegranate.__version__)'", 30) or []

        # 1. the service starts and its API answers
        s0 = start_daemon(con)
        check("pomegranated starts in the guest and its Unix-socket API "
              "answers (pomctl status)",
              bool(s0 and s0.get("ok") and s0.get("version")),
              f"status={s0} import={imported} log={daemon_log(con)}")

        # 2. it discovers and classifies the device's interfaces
        ifr = pomctl(con, "interfaces")
        ifaces = ifr.get("interfaces", []) if ifr.get("ok") else []
        kinds = {i["name"]: i["kind"] for i in ifaces}
        wifi = [i["name"] for i in ifaces if i["kind"] == "wifi"]
        eth = [i["name"] for i in ifaces if i["kind"] == "ethernet"]
        check("it discovers the device's interfaces and classifies them: "
              "loopback, the MT7921 Wi-Fi radio, and a wired port",
              kinds.get("lo") == "loopback" and len(wifi) >= 1 and
              len(eth) >= 1, f"kinds={kinds}")

        radio = wifi[0] if wifi else (eth[0] if eth else None)
        check("the MT7921 Wi-Fi radio is present (POMEGRANATE's audit radio)",
              bool(wifi), f"interfaces={list(kinds)}")

        # 3. a role is assigned, applied and reported back
        sr = pomctl(con, f"set-role {radio} audit") if radio else {}
        after = pomctl(con, "interfaces")
        check("a role is assigned and applied: the radio takes the audit role "
              "and its link is up",
              sr.get("ok") is True and role_of(after, radio) == "audit" and
              up_of(after, radio) is True,
              f"set={sr} role={role_of(after, radio)} up={up_of(after, radio)}")

        # 4. the assignment persists across a restart of the service
        pid0 = s0.get("pid") if s0 else None
        stop_daemon(con, pid0)
        s1 = start_daemon(con)
        after2 = pomctl(con, "interfaces")
        check("the role assignment persists across a restart of the service",
              bool(s1 and s1.get("ok") and s1.get("pid") != pid0) and
              role_of(after2, radio) == "audit",
              f"pid0={pid0} pid1={s1 and s1.get('pid')} "
              f"role={role_of(after2, radio)}")

        # 5. fail-closed: loopback and unknown roles are refused
        lo = pomctl(con, "set-role lo audit")
        bad = pomctl(con, f"set-role {radio} bogus")
        check("the model refuses a role on loopback and an unknown role "
              "(fail-closed)",
              lo.get("ok") is False and bad.get("ok") is False,
              f"lo={lo} bad={bad}")
    finally:
        emu.stop(name)
    if not args.keep and d.is_dir() and d.name.startswith("pomcore-"):
        import shutil
        shutil.rmtree(d, ignore_errors=True)
    print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
          f"{time.time() - t0:.0f} s")
    return 1 if check.failed else 0


if __name__ == "__main__":
    sys.exit(main())
