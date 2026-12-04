# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Campaigns: templated, automated engagement runs.

A campaign runs a named template — a set of modules to bring up, for a duration,
then bring down — and generates the engagement report at the end (optionally
delivering it). It is the automation the write-up deserves: one command stands up
a reconnaissance or a client-assessment run and hands back a report, the way
Hak5's Campaigns do.

The templates and the step plan are **pure** (host-tested). The ``Runner`` drives
them through callbacks the core supplies — execute one API op, build the report,
deliver it, log an event — so the orchestration is tested with fakes and no
emulator. The built-in templates are all **passive** (recon and the blue
detectors); a transmitting campaign is a later, scope-gated addition.
"""
import threading
import time

# name -> {description, modules (started in order, stopped in reverse), duration}
TEMPLATES = {
    "recon": {
        "description": "Reconnaissance (monitor only): survey the air.",
        "modules": ["recon"], "duration": 120},
    "blue-watch": {
        "description": "Blue watch: recon plus the evil-twin and deauth "
                       "detectors — detect, transmit nothing.",
        "modules": ["recon", "apwatch", "deauthwatch"], "duration": 300},
    "assess": {
        "description": "Client assessment (passive): recon, the blue detectors, "
                       "and handshake/PMKID capture.",
        "modules": ["recon", "apwatch", "deauthwatch", "capture"],
        "duration": 300},
}


def plan(name):
    """the ordered step plan for template @name, or None if unknown. Pure."""
    t = TEMPLATES.get(name)
    if not t:
        return None
    return {
        "name": name,
        "description": t["description"],
        "duration": t["duration"],
        "start": [{"op": "module.start", "name": m} for m in t["modules"]],
        "stop": [{"op": "module.stop", "name": m} for m in reversed(t["modules"])],
    }


def templates():
    """the catalogue, for listing"""
    return [{"name": n, "description": t["description"],
             "modules": list(t["modules"]), "duration": t["duration"]}
            for n, t in TEMPLATES.items()]


class Runner:
    """runs one campaign at a time through the core's callbacks.

    @execute(step)   -> run one API op dict (``{"op": ..., ...}``) and return it;
    @report_fn()     -> the report model, or None if there is no engagement;
    @deliver_fn(url) -> deliver the report to @url, returning the reply;
    @log_fn(**kw)    -> append an event to the engagement log.
    """

    def __init__(self, execute, report_fn, deliver_fn, log_fn):
        self.execute = execute
        self.report_fn = report_fn
        self.deliver_fn = deliver_fn
        self.log_fn = log_fn
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self._state = {"state": "idle", "name": None, "phase": None,
                       "started": None, "ends": None, "report": None,
                       "delivered": None, "error": None}

    def running(self):
        return self._state["state"] == "running"

    def status(self):
        with self._lock:
            return dict(self._state)

    def _set(self, **kw):
        with self._lock:
            self._state.update(kw)

    def start(self, name, duration=None, deliver_url=None, block=False):
        """begin the named campaign. Raises ValueError on an unknown template or
        if one is already running. @block runs it inline (for tests)."""
        p = plan(name)
        if p is None:
            raise ValueError(f"unknown campaign {name!r}")
        if self.running():
            raise ValueError("a campaign is already running")
        dur = p["duration"] if duration is None else max(0, int(duration))
        self._stop.clear()
        self._set(state="running", name=name, phase="starting",
                  started=time.time(), ends=time.time() + dur, report=None,
                  delivered=None, error=None)
        if block:
            self._run(p, dur, deliver_url)
        else:
            self._thread = threading.Thread(target=self._run,
                                            args=(p, dur, deliver_url),
                                            daemon=True)
            self._thread.start()
        return p

    def _run(self, p, dur, deliver_url):
        try:
            self.log_fn(event="campaign.start", name=p["name"], duration=dur)
            for step in p["start"]:
                self.execute(step)
            self._set(phase="running")
            self._stop.wait(dur)                    # interruptible dwell
            self._set(phase="stopping")
            for step in p["stop"]:
                self.execute(step)
            self._set(phase="reporting")
            model = self.report_fn()
            delivered = None
            if deliver_url and model is not None:
                rep = self.deliver_fn(deliver_url)
                delivered = bool(rep and rep.get("ok"))
            self.log_fn(event="campaign.done", name=p["name"],
                        delivered=delivered)
            self._set(state="done", phase="done",
                      report=_summary(model), delivered=delivered)
        except Exception as ex:                     # never leave it wedged
            self._set(state="done", phase="error", error=str(ex))
            self.log_fn(event="campaign.error", name=p["name"], error=str(ex))

    def stop(self):
        """end the dwell early; the stop/report phases still run"""
        if not self.running():
            return False
        self._stop.set()
        return True


def _summary(model):
    """a compact end-of-campaign summary from the report model"""
    if not model:
        return None
    s = model.get("summary") or {}
    return {"events": s.get("events"), "captures": s.get("captures"),
            "generated": model.get("generated")}
