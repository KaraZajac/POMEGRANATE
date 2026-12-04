# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""deauthwatch — the blue deauth-flood detector, the pair to the red `deauth`.

Like apwatch, it owns no radio and transmits nothing: it reads recon's live
picture through the core and reasons over it. recon records the deauth/disassoc
frames it hears per BSS over a short window; deauthwatch sweeps that table on an
interval, runs `deauthdetect`'s pure heuristic, and logs each newly-seen flood
once (de-duplicated) into the engagement as a `deauthwatch.alert`.

The heart is `deauthdetect.analyze()`, pure and unit-tested without a radio. The
module mirrors apwatch's watcher-thread lifecycle.
"""
import threading

from . import deauthdetect
from .module import Module, ModuleError, register

DEFAULT_INTERVAL = 2.0          # seconds between sweeps of the recon picture

# re-exported for convenience; the heuristic lives in deauthdetect.
analyze = deauthdetect.analyze


@register
class DeauthWatch(Module):
    NAME = "deauthwatch"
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
        self._alerts = []           # newly-seen floods, de-duped, in order
        self._seen = set()          # keys already alerted (worker thread only)
        self._sweeps = 0
        self._bss = 0

    def configure(self, interval=None):
        if self.running():
            raise ModuleError("deauthwatch: configure it before starting it")
        if interval is not None:
            v = float(interval)
            if v <= 0:
                raise ModuleError("deauthwatch: interval must be positive")
            self._interval = v

    def start(self):
        if self.running():
            return
        if self.core.recon_picture() is None:
            raise ModuleError("deauthwatch: recon is not available to watch")
        self._stop.clear()
        with self._lock:
            self._findings, self._alerts, self._seen = [], [], set()
            self._sweeps, self._bss = 0, 0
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
                    "sweeps": self._sweeps, "deauth_bss": self._bss,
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
        """read recon's deauth table once, run the heuristic, and log any flood
        not seen before as an alert. Called by the worker thread, and directly
        by the unit tests (no thread needed)."""
        pic = self.core.recon_picture()
        deauths = (pic or {}).get("deauths", [])
        found = deauthdetect.analyze(deauths)
        new = []
        for f in found:
            key = (f["kind"], f["bssid"])
            if key not in self._seen:       # _seen is the worker's alone
                self._seen.add(key)
                new.append(f)
                self.core.log_event(
                    event="deauthwatch.alert", kind=f["kind"],
                    severity=f["severity"], bssid=f["bssid"],
                    count=f["count"], rate=f["rate"],
                    broadcast=f["broadcast"], detail=f["detail"])
        with self._lock:
            self._findings = found
            self._bss = len(deauths)
            self._alerts.extend(new)
            self._sweeps += 1
