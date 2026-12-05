#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host checks for BLE recon (no emulator, no Bluetooth).

    tests/ble_unit.py

ble.parse_adv reads a BLE advertising payload; the blescan module aggregates
advertising reports into a device table and gates the live scan on BT hardware.
These checks cover the AD parser (flags, name, UUIDs, manufacturer data, signed
TX power, appearance, truncation), the device table, the honest hardware gate
(BT availability mocked), and the open `ble` op. Stdlib only.
"""
import pathlib
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import ble                            # noqa: E402
from pomegranate import blescan                        # noqa: E402
from pomegranate import btsniff                        # noqa: E402
from pomegranate import daemon as dmod                 # noqa: E402
from pomegranate import radio                          # noqa: E402


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


class FakeCore:
    state_dir = "/tmp"


def main():
    c = Checks()

    # 1. the AD parser: flags, complete name, a 16-bit service UUID, mfg data
    adv = bytes([2, 0x01, 0x06,
                 6, 0x09] + list(b"Pixel") +
                [3, 0x03, 0x0F, 0x18,            # service 0x180F (little-endian)
                 4, 0xFF, 0x4C, 0x00, 0x02])     # Apple (0x004C) + data 0x02
    p = ble.parse_adv(adv)
    c("parse_adv reads flags, name, a 16-bit service UUID, and manufacturer data",
      p["flags"] == 0x06 and p["name"] == "Pixel" and "180f" in p["services"]
      and p["mfg"] == {"company": 0x004C, "data": "02"}, f"p={p}")

    # 2. signed TX power, appearance, and truncation tolerance
    p2 = ble.parse_adv(bytes([2, 0x0A, 0xF4, 3, 0x19, 0x40, 0x03]))
    c("TX power is signed, appearance parses, and truncation never raises",
      p2["tx_power"] == -12 and p2["appearance"] == 0x0340
      and ble.parse_adv(bytes([5, 0x09, 0x61]))["name"] is None   # truncated
      and ble.parse_adv(b"")["flags"] is None, f"p2={p2}")

    # 3. the device table: aggregate reports, de-dup by address, rank by count
    bs = blescan.BleScan(FakeCore())
    bs.feed("aa:bb:cc:00:00:01", adv, rssi=-40, now=1000)
    bs.feed("aa:bb:cc:00:00:01", adv, rssi=-42, now=1001)
    bs.feed("aa:bb:cc:00:00:02", bytes([4, 0x08] + list(b"Tag")), rssi=-70,
            now=1002)
    devs = bs.devices()
    c("feed aggregates devices, de-duplicates by address, ranks by count",
      len(devs) == 2 and devs[0]["addr"] == "aa:bb:cc:00:00:01"
      and devs[0]["count"] == 2 and devs[0]["name"] == "Pixel"
      and devs[0]["rssi"] == -42 and devs[1]["name"] == "Tag", f"devs={devs}")

    # 4. the live scan gates honestly on BT hardware (availability mocked)
    orig = radio.bt_available
    try:
        radio.bt_available = lambda: False
        bs2 = blescan.BleScan(FakeCore())
        raised = False
        try:
            bs2.start()
        except blescan.ModuleError:
            raised = True
        c("start refuses honestly when no BT adapter is present",
          raised and not bs2.running()
          and bs2.status()["available"] is False)
    finally:
        radio.bt_available = orig

    # 4b. with an adapter, the live loop runs and feeds the table (btsniff
    #     mocked — the real HCI scan is the on-device check)
    class FakeSock:
        def close(self):
            pass

    saved = (radio.bt_available, btsniff.open_hci, btsniff.set_scan,
             btsniff.reports)
    try:
        radio.bt_available = lambda: True
        btsniff.open_hci = lambda *a, **k: FakeSock()
        btsniff.set_scan = lambda *a, **k: None
        btsniff.reports = lambda sock, stop: iter(
            [("de:ad:be:ef:00:01", adv, -55)])
        bs3 = blescan.BleScan(FakeCore())
        bs3.start()
        for _ in range(50):                 # let the reader thread feed once
            if bs3.devices():
                break
            time.sleep(0.02)
        running_before = bs3.running()
        bs3.stop()
        c("with an adapter, the live loop scans and feeds the device table",
          running_before and not bs3.running()
          and "de:ad:be:ef:00:01" in {x["addr"] for x in bs3.devices()},
          f"devices={bs3.devices()}")
    finally:
        (radio.bt_available, btsniff.open_hci, btsniff.set_scan,
         btsniff.reports) = saved

    # 5. the module declares what it is, and the open `ble` op answers
    d = blescan.BleScan(FakeCore()).describe()
    c("blescan declares: blue, no audit radio, transmits nothing",
      d["side"] == "blue" and d["interfaces"] == [] and d["transmits"] is False)
    with tempfile.TemporaryDirectory() as tmp:
        dm = dmod.Daemon(sock=str(pathlib.Path(tmp) / "s.sock"), state_dir=tmp)
        r = dm.handle({"op": "ble"}, authenticated=False)
        names = {m["name"] for m in
                 dm.handle({"op": "modules"}, authenticated=False)["modules"]}
        c("ble is an open op and blescan is a registered module",
          r["ok"] and r["devices"] == [] and "blescan" in names, f"r={r}")

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
