#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for interface discovery and classification.

    tests/interfaces_unit.py

interfaces.discover() reads /sys/class/net, and classifies each interface by the
kernel's signals (a wireless directory, DEVTYPE, the bound driver, the ARPHRD
type) rather than its name. Here we point the module's SYS at a crafted temp
tree and check each kind — wifi / ethernet / wwan / usb-gadget / loopback /
other — is read right, plus the record fields, _is_up, _uevent/_driver parsing,
and discover()'s ordering; then we run it against the host's own interfaces to
confirm it never raises and always finds loopback. Standard library only.
"""
import os
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import interfaces as ifc              # noqa: E402


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


def build_sys(root):
    """craft a /sys/class/net-like tree under @root; return the net dir path"""
    net = pathlib.Path(root) / "net"
    drv = pathlib.Path(root) / "bus" / "drivers"
    (drv / "g_ether").mkdir(parents=True)
    (drv / "mt7921e").mkdir(parents=True)

    def mk(name, files=None, dirs=None, driver=None):
        d = net / name
        d.mkdir(parents=True)
        for fn, val in (files or {}).items():
            (d / fn).write_text(val)
        for sub in (dirs or []):
            (d / sub).mkdir(parents=True)
        if driver:
            (d / "device").mkdir()
            os.symlink(drv / driver, d / "device" / "driver")

    mk("lo", {"type": "772", "flags": "0x9", "operstate": "unknown",
              "address": "00:00:00:00:00:00"})
    mk("wlan0", {"type": "1", "flags": "0x1003", "operstate": "up",
                 "address": "00:0c:e7:46:4f:02"}, dirs=["wireless"],
       driver="mt7921e")
    mk("wlan1", {"type": "1", "address": "00:0c:e7:46:4f:03"}, dirs=["phy80211"])
    mk("wwan0", {"type": "1", "uevent": "DEVTYPE=wwan\nINTERFACE=wwan0\n",
                 "address": "02:00:00:00:00:10"})
    mk("wwp0s0", {"type": "1", "address": "02:00:00:00:00:11"})   # name fallback
    mk("usb0", {"type": "1", "address": "02:00:00:00:00:20"}, driver="g_ether")
    mk("usbnet0", {"type": "1", "address": "02:00:00:00:00:21"})  # name fallback
    mk("eth0", {"type": "1", "flags": "0x1002", "operstate": "down",
                "address": "02:11:22:33:44:01"})
    mk("sit0", {"type": "776", "address": ""})                    # not ARPHRD_ETHER
    return str(net)


def main():
    c = Checks()

    # the loopback short-circuit does not touch /sys at all
    c("lo classifies as loopback with no sys read",
      ifc._classify("lo") == ifc.LOOPBACK)

    with tempfile.TemporaryDirectory() as tmp:
        saved = ifc.SYS
        ifc.SYS = build_sys(tmp)
        try:
            cl = ifc._classify
            c("wifi by a wireless directory", cl("wlan0") == ifc.WIFI)
            c("wifi by phy80211", cl("wlan1") == ifc.WIFI)
            c("wwan by DEVTYPE=wwan", cl("wwan0") == ifc.WWAN)
            c("wwan by name (wwp*)", cl("wwp0s0") == ifc.WWAN)
            c("usb gadget by the bound driver", cl("usb0") == ifc.USB)
            c("usb gadget by name (usb*)", cl("usbnet0") == ifc.USB)
            c("ethernet by ARPHRD_ETHER (type 1)", cl("eth0") == ifc.ETHERNET)
            c("other for a non-ether type", cl("sit0") == ifc.OTHER)

            c("_uevent parses key=value lines",
              ifc._uevent("wwan0").get("DEVTYPE") == "wwan")
            c("_driver reads the bound driver's basename",
              ifc._driver("wlan0") == "mt7921e")
            c("_driver is empty when none is bound", ifc._driver("eth0") == "")

            c("_is_up true when IFF_UP is set", ifc._is_up("wlan0") is True)
            c("_is_up false when IFF_UP is clear", ifc._is_up("eth0") is False)
            c("_is_up false when flags are absent", ifc._is_up("sit0") is False)

            rec = ifc.one("wlan0")
            c("one() returns the full record",
              rec["name"] == "wlan0" and rec["kind"] == ifc.WIFI
              and rec["mac"] == "00:0c:e7:46:4f:02" and rec["up"] is True
              and rec["operstate"] == "up" and rec["driver"] == "mt7921e"
              and isinstance(rec["addrs"], list), f"rec={rec}")
            c("one() operstate defaults to unknown",
              ifc.one("wwan0")["operstate"] == "unknown")

            names = [r["name"] for r in ifc.discover()]
            c("discover() lists every interface, sorted by name",
              names == sorted(names)
              and {"lo", "wlan0", "eth0", "usb0"} <= set(names), f"names={names}")
            kinds = {r["name"]: r["kind"] for r in ifc.discover()}
            c("discover() classifies each interface in the tree",
              kinds.get("lo") == ifc.LOOPBACK and kinds.get("wlan0") == ifc.WIFI
              and kinds.get("eth0") == ifc.ETHERNET, f"kinds={kinds}")
        finally:
            ifc.SYS = saved

    # against the host: it must run without raising and always find loopback
    host = ifc.discover()
    c("discover() runs on the host and finds loopback",
      isinstance(host, list)
      and any(r["name"] == "lo" and r["kind"] == ifc.LOOPBACK for r in host),
      f"host={[r['name'] for r in host]}")
    saved = ifc.SYS
    ifc.SYS = "/nonexistent/pomegranate-test"
    empty = ifc.discover()
    ifc.SYS = saved
    c("discover() on a missing /sys is empty, not an error", empty == [])

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
