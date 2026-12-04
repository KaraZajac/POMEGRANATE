#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host checks for the probe / SSID pool (no emulator).

    tests/pool_unit.py

pool.probe_pool ranks the SSIDs clients probe for over recon's stations, by
distinct clients. These checks cover the ranking, client de-duplication, dropping
empty SSIDs and no-MAC clients, and the open `pool` op. Stdlib only; under a sec.
"""
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import daemon as dmod                 # noqa: E402
from pomegranate import pool                           # noqa: E402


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
    stations = [
        {"mac": "aa:01", "probes": ["CorpWiFi", "Starbucks"]},
        {"mac": "aa:02", "probes": ["CorpWiFi"]},
        {"mac": "aa:03", "probes": ["CorpWiFi", "home-5G", ""]},  # "" dropped
        {"mac": "aa:01", "probes": ["CorpWiFi"]},                 # same client again
        {"mac": None, "probes": ["ghost"]},                      # no mac -> 0 clients
        {"mac": "aa:04", "probes": []},
    ]
    p = pool.probe_pool(stations)
    names = [e["ssid"] for e in p]
    top = p[0]

    c("probe_pool ranks SSIDs by distinct clients, most-wanted first",
      top["ssid"] == "CorpWiFi" and top["count"] == 3
      and set(top["clients"]) == {"aa:01", "aa:02", "aa:03"}, f"top={top}")
    c("a repeated client counts once; an empty SSID is dropped; a no-mac probe "
      "is kept with count 0",
      all(e["ssid"] for e in p) and "" not in names and "ghost" in names
      and next(e for e in p if e["ssid"] == "ghost")["count"] == 0, f"names={names}")
    c("the pool is sorted most-wanted first, then by name",
      [e["count"] for e in p] == sorted((e["count"] for e in p), reverse=True)
      and names[0] == "CorpWiFi", f"order={[(e['ssid'], e['count']) for e in p]}")
    c("an empty survey gives an empty pool", pool.probe_pool([]) == []
      and pool.probe_pool(None) == [])

    with tempfile.TemporaryDirectory() as tmp:
        d = dmod.Daemon(sock=str(pathlib.Path(tmp) / "s.sock"), state_dir=tmp)
        r = d.handle({"op": "pool"}, authenticated=False)
        c("pool is an open op (empty when recon has seen nothing)",
          r.get("ok") is True and r.get("pool") == [], f"r={r}")

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
