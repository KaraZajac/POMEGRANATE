# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""manawatch — blue detection of a Karma/MANA responder (PineAP-like behaviour).

The blue counterpart to the red ``mana`` module: it reasons over the very same
recon survey, owns no radio, and transmits nothing. It watches recon's live
access-point picture and flags a device that beacons a whole *pool* of SSIDs —
far more distinct names than a real access point advertises — as a Karma/MANA
responder. The heuristic is ``manadetect.analyze`` (pure, unit-tested on its
own); this module is the watcher around it, mirroring ``apwatch`` /
``deauthwatch``: it sweeps the picture on an interval, logs each newly-seen
finding once as a ``manawatch.alert``, and serves them over its op. It pairs with
the red ``mana`` module for the live two-Flipper catch over a shared airspace.
"""
import threading

from . import manadetect
from .module import Module, ModuleError, register

DEFAULT_INTERVAL = 2.0          # seconds between sweeps of the recon picture

# re-exported for convenience; the heuristic lives in manadetect.py
analyze = manadetect.analyze


@register
class ManaWatch(Module):
    NAME = "manawatch"
    SIDE = "blue"
    INTERFACES = ()             # it consumes recon's picture; it owns no radio
    TRANSMITS = False

    def __init__(self, core):
        super().__init__(core)
        self._lock = threading.Lock()
        self._thread = None
        self._stop = threading.Event()
        self._interval = DEFAULT_INTERVAL
        self._threshold = manadetect.DEFAULT_THRESHOLD
        self._findings = []
        self._alerts = []           # newly-seen findings, de-duped, in order
        self._seen = set()          # keys already alerted (worker thread only)
        self._sweeps = 0
        self._aps = 0

    def configure(self, interval=None, threshold=None):
        if self.running():
            raise ModuleError("manawatch: configure it before starting it")
        if interval is not None:
            v = float(interval)
            if v <= 0:
                raise ModuleError("manawatch: interval must be positive")
            self._interval = v
        if threshold is not None:
            t = int(threshold)
            if t < 2:
                raise ModuleError("manawatch: threshold must be at least 2")
            self._threshold = t

    def start(self):
        if self.running():
            return
        if self.core.recon_picture() is None:
            raise ModuleError("manawatch: recon is not available to watch")
        self._stop.clear()
        with self._lock:
            self._findings, self._alerts, self._seen = [], [], set()
            self._sweeps, self._aps = 0, 0
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        t = self._thread
        if t is not None:
            t.join(timeout=self._interval * 2 + 2)
        self._thread = None

    def running(self):
        return self._thread is not None and self._thread.is_alive()

    def status(self):
        with self._lock:
            worst = self._findings[0]["severity"] if self._findings else None
            return {"watching": self.running(), "interval": self._interval,
                    "threshold": self._threshold, "sweeps": self._sweeps,
                    "access_points": self._aps, "findings": len(self._findings),
                    "alerts": len(self._alerts), "worst": worst}

    def findings(self):
        with self._lock:
            return list(self._findings)

    def alerts(self):
        with self._lock:
            return list(self._alerts)

    # --- internals -----------------------------------------------------

    def _run(self):
        while not self._stop.is_set():
            self._sweep()
            self._stop.wait(self._interval)

    def _sweep(self):
        """read recon's picture once, run the heuristic, and log any finding not
        seen before as an alert. Called by the worker thread, and directly by the
        unit tests (no thread needed)."""
        pic = self.core.recon_picture()
        aps = (pic or {}).get("access_points", [])
        found = manadetect.analyze(aps, self._threshold)
        new = []
        for f in found:
            key = (f["kind"], f["oui"], tuple(f["ssids"]))
            if key not in self._seen:       # _seen is the worker's alone
                self._seen.add(key)
                new.append(f)
                self.core.log_event(
                    event="manawatch.alert", kind=f["kind"],
                    severity=f["severity"], oui=f["oui"], count=f["count"],
                    ssids=f["ssids"], detail=f["detail"])
        with self._lock:
            self._findings = found
            self._aps = len(aps)
            self._alerts.extend(new)
            self._sweeps += 1
