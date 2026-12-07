#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks the four Pineapple-parity modules on a running Flipper One.

    tests/parity_check.py [--keep]

Boots FlipperOneEmu, ships the package, and drives the new capabilities over the
real Unix-socket API in the guest:
 - all four modules register and describe themselves (datawall / clientscan /
   tracker / the portal template library), with the right side and transmit flag;
 - their open read ops answer;
 - the portal template library round-trips (configure a template, read it back);
 - the data wall's pcap tee arms through configure;
 - the client scanner's transmit gate holds end-to-end: with no engagement open,
   a configured target is refused, never scanned (authorize_transmit on-device);
 - the no-target / no-prereq guards fire.

Needs a Flipper OS build in the emulator (scripts/fetch_os.py). Standard library.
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


def start_daemon(con):
    con.run(f"sudo rm -f {SOCK}; {DAEMON} </dev/null >/tmp/pomd.log 2>&1 & echo up",
            20)
    for _ in range(30):
        time.sleep(1)
        if pomctl(con, "status").get("ok"):
            return True
    return False


def describe_of(mods, name):
    return next((m for m in mods if m.get("name") == name), None)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    name = f"pomparity-{os.getpid()}"
    d, con = emu.boot(name)
    try:
        emu.push_tree(con, emu.REPO / "pomegranate", OPT)
        up = start_daemon(con)
        check("pomegranated starts in the guest and its API answers", up,
              " / ".join(con.run("tail -n 8 /tmp/pomd.log", 15) or []))

        # 1. all four modules registered and describe correctly on-device
        mr = pomctl(con, "modules")
        mods = mr.get("modules", []) if mr.get("ok") else []
        names = {m.get("name") for m in mods}
        check("all four parity modules are registered on the device",
              {"datawall", "clientscan", "tracker"} <= names
              and "portal" in names, f"names={sorted(names)}")
        dw, csn, tk = (describe_of(mods, n) for n in
                       ("datawall", "clientscan", "tracker"))
        check("the data wall describes itself: red, receive-only",
              dw and dw.get("side") == "red" and dw.get("transmits") is False,
              f"dw={dw}")
        check("the client scanner describes itself: red, a transmitter",
              csn and csn.get("side") == "red" and csn.get("transmits") is True,
              f"clientscan={csn}")
        check("the tracker describes itself: both sides, receive-only",
              tk and tk.get("side") == "both" and tk.get("transmits") is False,
              f"tracker={tk}")

        # 2. the open read ops answer with their status shapes
        dwr, csr, tkr = (pomctl(con, op) for op in
                         ("datawall", "clientscan", "tracker"))
        check("the datawall / clientscan / tracker read ops answer",
              dwr.get("ok") and csr.get("ok") and tkr.get("ok")
              and "counts" in (dwr.get("status") or {})
              and "results" in (csr.get("status") or {})
              and "strength" in (tkr.get("status") or {}),
              f"dw={dwr.get('ok')} cs={csr.get('ok')} tk={tkr.get('ok')}")

        # 3. the portal template library round-trips over the API
        pt = pomctl(con, "module configure portal --template voucher")
        ps = pomctl(con, "portal")
        pst = ps.get("status", {})
        check("the portal template library round-trips (configure -> status)",
              pt.get("ok") and pst.get("template") == "voucher"
              and {t["name"] for t in pst.get("templates", [])}
              >= {"signin", "voucher", "update"},
              f"configure={pt.get('ok')} template={pst.get('template')}")

        # 4. the data wall's pcap tee arms through configure
        pc = pomctl(con, "module configure datawall --pcap on")
        pcs = pomctl(con, "datawall").get("status", {})
        check("the data wall's pcap tee arms through configure",
              pc.get("ok") and pcs.get("pcap") is True, f"pcap={pcs.get('pcap')}")

        # 5. the transmit gate holds end-to-end: no engagement -> refused
        pomctl(con, "module configure clientscan --targets 127.0.0.1 --ports 9")
        st = pomctl(con, "module start clientscan")
        res = {}
        for _ in range(20):
            time.sleep(0.5)
            s = pomctl(con, "clientscan").get("status", {})
            if not s.get("running"):
                res = {r["ip"]: r for r in s.get("results", [])}
                break
        check("the client scanner's transmit gate refuses a target with no "
              "engagement (authorize_transmit on-device)",
              st.get("ok") and res.get("127.0.0.1", {}).get("state") == "refused",
              f"start={st.get('ok')} result={res.get('127.0.0.1')}")

        # 6. a prereq guard fires: the tracker needs a channel / audit radio
        tn = pomctl(con, "module configure tracker --target 00:11:22:33:44:55")
        cg = pomctl(con, "module start tracker")   # no channel / audit role -> error
        check("the tracker refuses to start without a channel / audit radio",
              tn.get("ok") and cg.get("ok") is False and cg.get("error"),
              f"configure={tn.get('ok')} start={cg}")
    finally:
        emu.stop(name)
    if not args.keep and d.is_dir() and d.name.startswith("pomparity-"):
        shutil.rmtree(d, ignore_errors=True)
    print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
          f"{time.time() - t0:.0f} s")
    return 1 if check.failed else 0


if __name__ == "__main__":
    sys.exit(main())
