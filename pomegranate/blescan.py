# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Bluetooth recon (blue side): a BLE advertising scan.

The Flipper One has Bluetooth, so a BLE survey — the devices advertising nearby,
by address, name, RSSI and manufacturer — is a natural audit source, the Pager's
Bluetooth to our own. The advertising parser (``ble.py``) and this device table
are host-tested; the **live scan** needs BT hardware and a stack (BlueZ HCI LE
scan) the emulator image does not carry, so ``start`` gates on
``radio.bt_available()`` and reports its absence honestly, exactly as the
enterprise evil twin does for hostapd. ``feed`` is what the live scan would call
per HCI LE Advertising Report, so the table is driven and tested now.
"""
import time

from . import ble, radio
from .module import Module, ModuleError, register


@register
class BleScan(Module):
    NAME = "blescan"
    SIDE = "blue"
    INTERFACES = ()                 # Bluetooth, not the audit radio
    TRANSMITS = False

    def __init__(self, core):
        super().__init__(core)
        self._devices = {}
        self._running = False
        self._error = None

    def start(self):
        if self._running:
            return
        if not radio.bt_available():
            self._error = "no Bluetooth adapter"
            raise ModuleError(
                "blescan: no Bluetooth adapter present (the emulator image "
                "carries none). The BLE advertising parser and the device table "
                "are ready; the live HCI LE scan needs BT hardware.")
        self._running = True        # the live HCI LE scan loop is the hardware path

    def stop(self):
        self._running = False

    def running(self):
        return self._running

    def feed(self, addr, adv_bytes, rssi=None, now=None):
        """apply one advertising report to the device table; return the device"""
        now = int(now if now is not None else time.time())
        p = ble.parse_adv(adv_bytes)
        d = self._devices.setdefault(addr, {"addr": addr, "first_seen": now,
                                            "count": 0})
        d.update({"name": p["name"] or d.get("name"), "rssi": rssi,
                  "services": p["services"] or d.get("services") or [],
                  "mfg": p["mfg"] or d.get("mfg"), "flags": p["flags"],
                  "last_seen": now})
        d["count"] += 1
        return d

    def devices(self):
        return sorted(self._devices.values(),
                      key=lambda x: (-(x.get("count") or 0), x["addr"]))

    def status(self):
        return {"running": self._running, "devices": len(self._devices),
                "available": radio.bt_available(), "error": self._error}
