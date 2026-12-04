#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host checks for the WiGLE CSV export (no emulator).

    tests/wigle_unit.py

wigle.to_csv turns recon's access points + the device position into the WiGLE
wardriving CSV. These checks parse the output back with the stdlib csv reader (so
they prove it is valid, escaped CSV): the pre-header and header, the AuthMode
mapping, the geotag columns (filled and blank), FirstSeen from the epoch, and the
open `wigle` op. Standard library only; well under a second.
"""
import csv as csvmod
import io
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import daemon as dmod                 # noqa: E402
from pomegranate import wigle                          # noqa: E402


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
    aps = [
        {"bssid": "a2:11:22:33:44:01", "ssid": "ACME-Corp", "channel": 36,
         "band": "5", "suite": "wpa2-psk", "signal": -52,
         "first_seen": 1700000000},
        {"bssid": "02:66:77:88:99:aa", "ssid": "ACME, Guest", "channel": 6,
         "band": "2.4", "security": "open", "signal": -41},
        {"bssid": "a2:11:22:33:44:03", "ssid": "ACME-Secure", "channel": 149,
         "suite": "wpa2+wpa3-sae", "signal": -58},
        {"bssid": "c0:ff:ee:00:00:09", "ssid": None, "channel": 11,
         "suite": "wpa2-psk", "signal": -77},
    ]
    pos = {"lat": 37.3317, "lon": -122.0325, "alt": 30}
    csv = wigle.to_csv(aps, position=pos, app_release="0.9.0")
    lines = csv.splitlines()

    # 1. the WiGLE pre-header and the column header, then one row per AP
    c("the CSV opens with the WiGLE pre-header and the column header",
      lines[0].startswith("WigleWifi-1.4,appRelease=0.9.0")
      and lines[1] == wigle.HEADER and len(lines) == 2 + len(aps),
      f"first={lines[0][:40]!r} n={len(lines)}")

    rows = list(csvmod.reader(io.StringIO("\n".join(lines[2:]))))

    # 2. AuthMode maps open / WPA2 / WPA3(+transition)
    c("AuthMode maps open, WPA2 and WPA3",
      rows[0][2] == "[WPA2-PSK-CCMP][ESS]" and rows[1][2] == "[ESS]"
      and rows[2][2] == "[WPA3-SAE][ESS]", f"modes={[r[2] for r in rows]}")

    # 3. an SSID with a comma round-trips (valid, escaped CSV); a hidden SSID is blank
    c("a comma in an SSID is escaped and round-trips; hidden SSID is blank",
      rows[1][1] == "ACME, Guest" and rows[3][1] == "",
      f"ssid1={rows[1][1]!r} ssid3={rows[3][1]!r}")

    # 4. the position geotags every row (7-dp lat/lon, altitude), type WIFI
    c("the device position fills the coordinate columns",
      rows[0][6] == "37.3317000" and rows[0][7] == "-122.0325000"
      and rows[0][8] == "30" and rows[0][10] == "WIFI"
      and rows[0][4] == "36" and rows[0][5] == "-52",
      f"row0={rows[0]}")

    # 5. FirstSeen comes from the epoch first_seen (UTC)
    c("FirstSeen is formatted from the epoch first_seen",
      rows[0][3].startswith("2023-11-14"), f"first_seen={rows[0][3]!r}")

    # 6. with no fix, the coordinate columns are blank (row still useful)
    nogeo = list(csvmod.reader(io.StringIO(
        "\n".join(wigle.to_csv(aps, position=None).splitlines()[2:]))))
    c("without a position the coordinate columns are blank",
      nogeo[0][6] == "" and nogeo[0][7] == "" and nogeo[0][0] == "a2:11:22:33:44:01",
      f"row0={nogeo[0]}")

    # 7. the open `wigle` op returns a WiGLE CSV (no token)
    with tempfile.TemporaryDirectory() as tmp:
        d = dmod.Daemon(sock=str(pathlib.Path(tmp) / "s.sock"), state_dir=tmp)
        r = d.handle({"op": "wigle"}, authenticated=False)
        c("the wigle op is open and returns a WiGLE CSV",
          r.get("ok") is True and r.get("csv", "").startswith("WigleWifi-1.4")
          and wigle.HEADER in r["csv"] and r.get("count") == 0,
          f"ok={r.get('ok')} count={r.get('count')}")

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
