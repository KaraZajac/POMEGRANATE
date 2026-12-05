# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Bluetooth recon (blue side): a live BLE advertising scan.

The Flipper One has Bluetooth, so a BLE survey — the devices advertising nearby,
by address, name, RSSI, services and manufacturer — is a natural audit source,
the Pager's Bluetooth to our own. The advertising parser is ``ble.py``; the live
scan turns on an LE scan on the controller and reads each advertising report off
a raw HCI socket (``btsniff.py``), feeding the device table. ``start`` still
gates on ``radio.bt_available()`` and refuses honestly when no adapter is
present; the table-building ``feed`` is pure and host-tested, and the live loop
drives it.
"""
import threading
import time

from . import ble, btsniff, radio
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
        self._lock = threading.Lock()
        self._thread = None
        self._stop = threading.Event()
        self._sock = None

    def start(self):
        if self._running:
            return
        if not radio.bt_available():
            self._error = "no Bluetooth adapter"
            raise ModuleError(
                "blescan: no Bluetooth adapter present (an HCI controller under "
                "/sys/class/bluetooth). The parser and device table are ready; a "
                "live scan needs the Bluetooth radio.")
        try:
            self._sock = btsniff.open_hci(0)
            btsniff.set_scan(self._sock, True)
        except OSError as e:
            raise ModuleError(f"blescan: cannot start the LE scan: {e}")
        with self._lock:
            self._devices = {}
        self._error = None
        self._running = True
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        if not self._running:
            return
        self._stop.set()
        if self._sock is not None:
            try:
                btsniff.set_scan(self._sock, False)
            except OSError:
                pass
        t = self._thread
        if t is not None:
            t.join(timeout=2)
        self._thread = None
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        self._running = False

    def running(self):
        return self._running

    def _run(self):
        for addr, adv, rssi in btsniff.reports(self._sock, self._stop.is_set):
            self.feed(addr, adv, rssi)

    def feed(self, addr, adv_bytes, rssi=None, now=None):
        """apply one advertising report to the device table; return the device"""
        now = int(now if now is not None else time.time())
        p = ble.parse_adv(adv_bytes)
        with self._lock:
            d = self._devices.setdefault(addr, {"addr": addr, "first_seen": now,
                                                "count": 0})
            d.update({"name": p["name"] or d.get("name"), "rssi": rssi,
                      "services": p["services"] or d.get("services") or [],
                      "mfg": p["mfg"] or d.get("mfg"), "flags": p["flags"],
                      "last_seen": now})
            d["count"] += 1
            return dict(d)

    def devices(self):
        with self._lock:
            return sorted((dict(x) for x in self._devices.values()),
                          key=lambda x: (-(x.get("count") or 0), x["addr"]))

    def status(self):
        with self._lock:
            n = len(self._devices)
        return {"running": self._running, "devices": n,
                "available": radio.bt_available(), "error": self._error}
