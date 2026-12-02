#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the recon live picture (no emulator, no radio).

    tests/recon_unit.py

Feeds parsed frames into `recon.Picture` and checks the tables it builds: an
access point from a beacon (its fields and beacon count), a station from a
client's probe (the SSIDs it probes, the device name it leaks), a client
associated to a BSS from a data frame, and that an AP's own frames and broadcast
transmitters are never mistaken for stations. Plus the module's configure
validation and what it declares about itself. Pure, standard library, under a
second.
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import recon                          # noqa: E402
from pomegranate.dot11 import Frame                    # noqa: E402
from pomegranate.module import ModuleError            # noqa: E402

AP = "02:0c:e7:46:4f:a0"
CLIENT = "06:4f:4d:00:00:01"
BC = "ff:ff:ff:ff:ff:ff"


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


def frame(name, **kw):
    f = Frame()
    f.ok = True
    f.name = name
    for k, v in kw.items():
        setattr(f, k, v)
    return f


def main():
    c = Checks()

    # 1. a beacon builds an access point; a second one counts
    p = recon.Picture()
    bc = frame("beacon", bssid=AP, transmitter=AP, ssid="Net", channel=6,
               band="2.4", security="wpa2", signal=-40)
    p.update(bc, now=100)
    p.update(bc, now=102)
    ap = p.aps.get(AP, {})
    c("a beacon builds an AP with its fields and a beacon count",
      ap.get("ssid") == "Net" and ap.get("channel") == 6 and
      ap.get("band") == "2.4" and ap.get("security") == "wpa2" and
      ap.get("signal") == -40 and ap.get("beacons") == 2 and
      ap.get("first_seen") == 100 and ap.get("last_seen") == 102, ap)

    # 2. a probe response builds an AP too, but is not counted as a beacon
    p2 = recon.Picture()
    p2.update(frame("probe-resp", bssid=AP, transmitter=AP, ssid="Net"))
    c("a probe response builds an AP, not counted as a beacon",
      AP in p2.aps and p2.aps[AP]["beacons"] == 0, p2.aps)

    # 3. a client's probe request: a station, its probed SSID, its WPS name;
    #    a wildcard (empty) SSID is not recorded as a probe
    p3 = recon.Picture()
    p3.update(frame("probe-req", transmitter=CLIENT, bssid=BC, ssid="HomeNet",
                    dev_name="Phone", dev_type=(10, 1)))
    p3.update(frame("probe-req", transmitter=CLIENT, bssid=BC, ssid=""))
    st = p3.stations.get(CLIENT, {})
    c("a client's probe builds a station with its probed SSID and WPS name",
      st.get("probes") == ["HomeNet"] and st.get("name") == "Phone" and
      st.get("kind") == [10, 1] and st.get("frames") == 2, st)

    # 4. a data frame to the AP associates the client; the AP's own frames
    #    (transmitter == bssid) are never a station
    p4 = recon.Picture()
    p4.update(frame("qos-data", transmitter=CLIENT, bssid=AP, to_ds=True))
    p4.update(frame("qos-data", transmitter=AP, bssid=AP, from_ds=True))
    p4.update(frame("assoc-resp", transmitter=AP, bssid=AP))
    c("a data frame associates the client to the BSS; the AP is not a station",
      p4.stations.get(CLIENT, {}).get("associated") == AP and
      AP not in p4.stations, (list(p4.stations), p4.stations.get(CLIENT)))

    # 5. broadcast / empty transmitters and failed frames are ignored
    p5 = recon.Picture()
    p5.update(frame("data", transmitter=BC, bssid=AP))
    p5.update(frame("data", transmitter=None, bssid=AP))
    bad = Frame()                               # ok is False
    p5.update(bad)
    c("broadcast/empty transmitters and failed frames add no stations",
      p5.stations == {} and p5.aps == {})

    # 6. snapshot separates and sorts the two tables
    p6 = recon.Picture()
    p6.update(frame("beacon", bssid=AP, transmitter=AP, ssid="Net"))
    p6.update(frame("probe-req", transmitter=CLIENT, bssid=BC, ssid="x"))
    snap = p6.snapshot()
    c("snapshot separates access points and stations",
      [a["bssid"] for a in snap["access_points"]] == [AP] and
      [s["mac"] for s in snap["stations"]] == [CLIENT], snap)

    # 7. the module declares what it is (both sides, needs audit, no transmit)
    r = recon.Recon(core=None)
    d = r.describe()
    c("recon declares: both sides, needs an audit radio, transmits nothing",
      d["side"] == "both" and d["interfaces"] == ["audit"] and
      d["transmits"] is False and d["running"] is False, d)

    # 8. configure sets a sweep, and rejects an empty or non-positive one
    r.configure(channels=[6, 36], dwell=0.5)
    ok_set = r._channels == [6, 36] and r._dwell == 0.5
    rej = 0
    for bad_kw in ({"channels": []}, {"dwell": 0}, {"dwell": -1}):
        try:
            r.configure(**bad_kw)
        except ModuleError:
            rej += 1
    c("configure sets the sweep and rejects an empty/non-positive one",
      ok_set and rej == 3, (r._channels, r._dwell, rej))

    # 9. the default sweep spans 2.4 and 5 GHz (so it finds both bands)
    c("the default sweep spans 2.4 and 5 GHz",
      6 in recon.DEFAULT_CHANNELS and 36 in recon.DEFAULT_CHANNELS)

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
