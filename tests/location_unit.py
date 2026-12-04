#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host checks for the device position and the log geotagging (no emulator).

    tests/location_unit.py

location.Location holds a manual site fix or the modem's GNSS (injected here via
POMEGRANATE_GNSS, since the emulator has none); engagementlog stamps every entry
with the current fix through a provider; and the core exposes `location` (open)
and `set-location` (gated), with the set itself geotagged in the log.
Standard library only; well under a second.
"""
import os
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import daemon as dmod                # noqa: E402
from pomegranate import engagementlog                 # noqa: E402
from pomegranate import location as loc               # noqa: E402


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
    os.environ.pop("POMEGRANATE_GNSS", None)

    # 1. a manual fix is validated, held, and reported with its source
    L = loc.Location()
    c("a fresh Location has no position", L.current() is None
      and L.available() is False)
    fix = L.set_manual(37.3317, -122.0325, alt=30, label="ACME HQ")
    cur = L.current()
    c("set_manual holds the fix and reports source=manual",
      cur and cur["source"] == "manual" and abs(cur["lat"] - 37.3317) < 1e-9
      and abs(cur["lon"] + 122.0325) < 1e-9 and cur["alt"] == 30.0
      and cur["label"] == "ACME HQ", f"cur={cur}")

    # 2. out-of-range or missing coordinates are rejected
    bad = 0
    for args in [(200, 0), (0, 999), (None, 1), (1, None)]:
        try:
            L.set_manual(*args)
        except (ValueError, TypeError):
            bad += 1
    c("out-of-range or missing coordinates are rejected", bad == 4, f"bad={bad}")

    # 3. GNSS (injected) wins over a manual fix and carries source=gnss
    os.environ["POMEGRANATE_GNSS"] = "51.5,-0.12,5"
    g = L.current()
    c("an available GNSS fix wins over the manual one",
      g and g["source"] == "gnss" and abs(g["lat"] - 51.5) < 1e-9
      and L.gnss_available() is True, f"g={g}")
    os.environ.pop("POMEGRANATE_GNSS", None)
    c("with GNSS gone the manual fix returns",
      L.current()["source"] == "manual" and L.gnss_available() is False)
    L.clear()
    c("clear() removes the manual fix", L.current() is None)

    # 4. the engagement log stamps every entry via the provider
    engagementlog.set_position_provider(lambda: {"lat": 1.0, "lon": 2.0,
                                                 "source": "manual"})
    e = engagementlog.entry({"event": "x"})
    c("engagementlog.entry stamps pos from the provider",
      e["pos"] == {"lat": 1.0, "lon": 2.0, "source": "manual"}
      and e["event"] == "x" and "ts" in e, f"e={e}")
    engagementlog.set_position_provider(lambda: 1 / 0)      # provider raises
    c("a raising provider degrades to pos=None (never crashes a log write)",
      engagementlog.entry({"event": "y"})["pos"] is None)
    engagementlog.set_position_provider(None)

    # 5. the core ops: location (open), set-location (gated), log geotagged
    with tempfile.TemporaryDirectory() as tmp:
        d = dmod.Daemon(sock=str(pathlib.Path(tmp) / "s.sock"), state_dir=tmp)
        r = d.handle({"op": "location"}, authenticated=False)
        c("location is an open op and starts empty",
          r["ok"] and r["position"] is None and r["gnss"] is False, f"r={r}")
        no = d.handle({"op": "set-location", "lat": 37.33, "lon": -122.03},
                      authenticated=False)
        c("set-location is gated (refused without auth)",
          no.get("ok") is False and no.get("auth") is True, f"no={no}")
        d.handle({"op": "engagement.open", "name": "geo",
                  "authorization": "SOW-GEO"}, authenticated=True)
        ok = d.handle({"op": "set-location", "lat": 37.33, "lon": -122.03,
                       "alt": 12, "label": "HQ"}, authenticated=True)
        c("set-location sets the manual fix and is visible on the open read",
          ok["ok"] and ok["position"]["source"] == "manual"
          and d.handle({"op": "location"}, authenticated=False)["position"]["label"] == "HQ",
          f"ok={ok}")
        log = d.handle({"op": "engagement.log"}, authenticated=False)["log"]
        locset = [x for x in log if x.get("event") == "location.set"]
        c("the location.set entry — and the log — is geotagged with the fix",
          bool(locset) and locset[-1].get("pos")
          and abs(locset[-1]["pos"]["lat"] - 37.33) < 1e-6, f"locset={locset}")
        bad = d.handle({"op": "set-location", "lat": 200, "lon": 0},
                       authenticated=True)
        c("an out-of-range set-location is refused with the reason",
          bad.get("ok") is False and "range" in (bad.get("error") or ""),
          f"bad={bad}")
        cl = d.handle({"op": "set-location", "clear": True}, authenticated=True)
        c("set-location --clear removes the manual fix",
          cl["ok"] and cl["position"] is None, f"cl={cl}")
        st = d.handle({"op": "status"}, authenticated=False)
        c("status carries the position field", "position" in st, f"st_keys={sorted(st)}")

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
