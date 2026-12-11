#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the red MANA pool-beacon module.

    tests/mana_unit.py

Checks the pure core (bssid_for, select, pool_ssids) and — the important part —
that the module beacons only in-scope SSIDs: start gathers the candidates (a
configured list, or recon's probe pool), and each one must pass the core's
transmit gate (authorize_transmit, the one chokepoint), so "impersonate all" is
bounded to the engagement's scope, fail-closed. No emulator, no radio: the gate
and selection run before any radio work, so the refusal / selection paths are
host-testable. Under a second.
"""
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import daemon, mana                      # noqa: E402
from pomegranate.module import ModuleError                # noqa: E402


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


def core():
    return daemon.Daemon(state_dir=tempfile.mkdtemp())


def engage(d, allow=("Home", "Cafe")):
    d.h_engagement_open({"name": "t", "operator": "me", "authorization": "SOW"})
    for ssid in allow:
        d.h_scope_add({"list": "allow", "kind": "ssid", "value": ssid})


def start_err(m):
    try:
        m.start()
        return None
    except ModuleError as e:
        return str(e)


def main():
    c = Checks()

    # 1. bssid_for: deterministic, locally-administered, a shared OUI, distinct
    b1, b2, b1b = mana.bssid_for("Home"), mana.bssid_for("Cafe"), \
        mana.bssid_for("Home")
    c("bssid_for is deterministic, LAA, shares the base OUI, distinct per SSID",
      b1 == b1b and b1 != b2 and b1[:8] == b2[:8] == mana.BASE_OUI
      and (int(b1[:2], 16) & 0x02) == 0x02, (b1, b2))

    # 2. select: in-scope only, de-duplicated, order preserved, capped at limit
    chosen = mana.select(["Home", "Cafe", "Home", "", "Evil", "Hotel"],
                         lambda s: s != "Evil", limit=3)
    c("select keeps in-scope, de-dups, preserves order, caps at the limit",
      chosen == ["Home", "Cafe", "Hotel"], chosen)
    c("select with nothing in scope is empty (fail-closed)",
      mana.select(["A", "B"], lambda s: False) == [])

    # 3. pool_ssids draws the probed names from recon's stations, most-wanted
    stations = [{"mac": "aa", "probes": ["Home", "Cafe"]},
                {"mac": "bb", "probes": ["Home"]},
                {"mac": "cc", "probes": ["Office"]}]
    c("pool_ssids ranks the probed SSIDs, most distinct clients first",
      mana.pool_ssids(stations)[0] == "Home"
      and set(mana.pool_ssids(stations)) == {"Home", "Cafe", "Office"},
      mana.pool_ssids(stations))

    # 4. the module describes itself: red, transmits, needs an audit radio
    m = core()._modules["mana"]
    d0 = m.describe()
    c("mana describes itself: red, transmits, needs an audit radio",
      d0["side"] == "red" and d0["transmits"] is True
      and d0["interfaces"] == ["audit"], d0)

    # 5. no engagement -> the gate refuses every candidate, so none is beaconed
    d1 = core()
    m1 = d1._modules["mana"]
    m1.configure(ssids="Home,Cafe")
    e1 = start_err(m1)
    c("with no engagement, no candidate is in scope -> refused before the radio",
      e1 is not None and "no candidate SSID is in scope" in e1
      and m1.running() is False, e1)

    # 6. an engagement that allows only some SSIDs -> only those pass the gate
    d2 = core()
    engage(d2, allow=("Home",))                 # Cafe is out of scope
    m2 = d2._modules["mana"]
    m2.configure(ssids="Home,Cafe,Evil")
    e2 = start_err(m2)                           # Home is in scope -> past the gate
    log = [r for r in d2.h_engagement_log({}).get("log", [])
           if r.get("event") == "transmit.authorized"]
    c("with Home in scope, start clears the gate (fails only at the radio)",
      e2 is not None and "no candidate SSID is in scope" not in e2
      and ("iw/ip not found" in e2 or "no audit radio" in e2), e2)
    c("the gate authorised only the in-scope SSID (Home), not Cafe/Evil",
      [r.get("value") for r in log] == ["Home"], log)

    # 7. a configured allow of nothing relevant -> 'no candidate in scope'
    d3 = core()
    engage(d3, allow=("Corp-*",))
    m3 = d3._modules["mana"]
    m3.configure(ssids="Home,Cafe")
    e3 = start_err(m3)
    c("candidates all out of scope -> refused, nothing beaconed",
      e3 is not None and "no candidate SSID is in scope" in e3, e3)

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
