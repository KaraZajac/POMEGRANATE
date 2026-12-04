# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""apwatch — the first blue module: evil-twin / rogue-access-point detection.

The blue counterpart to the red rogue AP: it reasons over the very same recon
survey. It transmits nothing and owns no radio — it watches recon's live
access-point picture and runs a set of heuristics over it, surfacing evil twins
as findings and logging each newly-seen one into the engagement as an alert.

The strongest, lowest-false-positive signal is a single SSID advertised by more
than one BSSID with **different security**: a legitimate ESS is internally
consistent, so a mismatched twin — above all an OPEN twin of a secured network,
or a WPA2 twin of a WPA3 one — is the classic evil-twin / Karma lure (and ties
straight to the WPA3 downgrade test). A duplicate SSID with *matching* security
is reported as context, not an alarm. BSSID-MAC tells (a locally-administered
beacon source) and over-time tells (a BSSID that jumps channel) are weak here —
software APs and the emulator all beacon from `02:` MACs — so they ride along as
attributes, not alarms.

The heart is `analyze()`, a pure function of the AP table, so the detection
logic is unit-tested without a radio (as recon's `Picture` is). Delivering the
alerts to the device screen is the UI increment; the live two-Flipper
red-against-blue catch over a shared airspace is the next.
"""
import threading

from . import apdetect
from .module import Module, ModuleError, register

DEFAULT_INTERVAL = 2.0          # seconds between sweeps of the recon picture


# --- the detection (pure) ------------------------------------------------
# analyze() and its helpers live in apdetect.py, kept import-light so the
# heuristics are unit-tested on their own. Re-exported here for convenience.
analyze = apdetect.analyze


# --- the module ----------------------------------------------------------

@register
class ApWatch(Module):
    NAME = "apwatch"
    SIDE = "blue"
    INTERFACES = ()             # it consumes recon's picture; it owns no radio
    TRANSMITS = False

    def __init__(self, core):
        super().__init__(core)
        self._lock = threading.Lock()
        self._thread = None
        self._stop = threading.Event()
        self._interval = DEFAULT_INTERVAL
        self._findings = []
        self._alerts = []           # newly-seen findings, de-duped, in order
        self._seen = set()          # keys already alerted (worker thread only)
        self._sweeps = 0
        self._aps = 0

    def configure(self, interval=None):
        if self.running():
            raise ModuleError("apwatch: configure it before starting it")
        if interval is not None:
            v = float(interval)
            if v <= 0:
                raise ModuleError("apwatch: interval must be positive")
            self._interval = v

    def start(self):
        if self.running():
            return
        if self.core.recon_picture() is None:
            raise ModuleError("apwatch: recon is not available to watch")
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
                    "sweeps": self._sweeps, "access_points": self._aps,
                    "findings": len(self._findings),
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
        """read recon's picture once, run the heuristics, and log any finding
        not seen before as an alert. Called by the worker thread, and directly
        by the unit tests (no thread needed)."""
        pic = self.core.recon_picture()
        aps = (pic or {}).get("access_points", [])
        found = apdetect.analyze(aps)
        new = []
        for f in found:
            key = (f["kind"], f["ssid"], tuple(f["bssids"]))
            if key not in self._seen:       # _seen is the worker's alone
                self._seen.add(key)
                new.append(f)
                self.core.log_event(
                    event="apwatch.alert", kind=f["kind"],
                    severity=f["severity"], ssid=f["ssid"],
                    bssids=f["bssids"], detail=f["detail"])
        with self._lock:
            self._findings = found
            self._aps = len(aps)
            self._alerts.extend(new)
            self._sweeps += 1
