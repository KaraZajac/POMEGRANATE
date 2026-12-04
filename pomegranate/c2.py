# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fleet: a lightweight, self-hosted C2 agent.

Beyond the one-shot report deliver, a fleet of POMEGRANATE devices can check in to
a C2 server the operator runs: each device beacons its status on an interval, and
the C2 can task it. This is the self-hosted slice of what Hak5's Cloud C2 does.

**Bounded by design.** It is OFF until the operator enrolls; it talks only to the
configured URL; it authenticates with an enrollment secret; and the C2 can trigger
only the **bounded task set** below — never arbitrary ops. Each task still runs
through the core's own scope and transmit gates, so the C2 can ask the device to
run what the operator already put on it, nothing more.

Tasks the C2 may return (executed, the result reported next check-in):

    {"task": "campaign", "name": <template>, "deliver": <url?>}
    {"task": "payload",  "name": <payload>}
    {"task": "report",   "url": <collector>}   -- deliver the report there
    {"task": "stop"}                            -- stop the running campaign/payload

``check_in()`` is one round (POST status + pending results, run the returned
tasks); the loop just calls it on the interval. Host-tested against a loopback C2.
"""
import json
import threading
import time
import urllib.request

TASKS = ("campaign", "payload", "report", "stop")


class Agent:
    """the device's C2 agent. @execute_task(task) runs one bounded task and
    returns its reply; @status_fn() is the device status to beacon; @log_fn logs."""

    def __init__(self, execute_task, status_fn, log_fn):
        self.execute_task = execute_task
        self.status_fn = status_fn
        self.log_fn = log_fn
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self._cfg = None                     # {url, device, secret, interval}
        self._pending = []                   # results to report next check-in
        self._state = {"enrolled": False, "url": None, "device": None,
                       "last_checkin": None, "last_error": None, "tasks_run": 0}

    def enrolled(self):
        return self._state["enrolled"]

    def status(self):
        with self._lock:
            return dict(self._state)

    def _set(self, **kw):
        with self._lock:
            self._state.update(kw)

    def enroll(self, url, device, secret, interval=60, start=True):
        """enrol with a C2. Raises ValueError on a bad URL. @start runs the
        check-in loop (false for tests, which drive check_in directly)."""
        if not str(url or "").lower().startswith(("http://", "https://")):
            raise ValueError("a http(s) C2 url is required")
        with self._lock:
            self._cfg = {"url": url, "device": device or "pomegranate",
                         "secret": secret or "",
                         "interval": max(5, int(interval or 60))}
        self._set(enrolled=True, url=url, device=self._cfg["device"],
                  last_error=None)
        self._stop.clear()
        if start and (self._thread is None or not self._thread.is_alive()):
            self._thread = threading.Thread(target=self._loop, daemon=True)
            self._thread.start()
        self.log_fn(event="c2.enroll", url=url, device=self._cfg["device"])

    def unenroll(self):
        self._stop.set()
        self._set(enrolled=False)
        self.log_fn(event="c2.unenroll")

    def _loop(self):
        while not self._stop.is_set():
            try:
                self.check_in()
            except Exception as ex:
                self._set(last_error=str(ex))
            self._stop.wait(self._cfg["interval"] if self._cfg else 60)

    def check_in(self):
        """one round: POST status + pending results, run the tasks C2 returns,
        and queue their results for the next round. Returns the tasks run."""
        with self._lock:
            cfg = dict(self._cfg) if self._cfg else None
            pending, self._pending = self._pending, []
        if not cfg:
            return 0
        body = json.dumps({"device": cfg["device"], "status": self.status_fn(),
                           "results": pending}).encode()
        headers = {"Content-Type": "application/json",
                   "Authorization": f"Bearer {cfg['secret']}",
                   "User-Agent": "pomegranate-c2"}
        req = urllib.request.Request(cfg["url"], data=body, headers=headers,
                                     method="POST")
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode() or "{}")
        except Exception as ex:
            self._set(last_error=str(ex))
            raise
        results, ran = [], 0
        for task in (data.get("tasks") or []):
            if task.get("task") in TASKS:
                rep = self.execute_task(task)
                results.append({"task": task.get("task"),
                                "ok": bool(rep and rep.get("ok"))})
                ran += 1
        with self._lock:
            self._pending.extend(results)
            self._state["tasks_run"] += ran
            self._state["last_checkin"] = time.time()
            self._state["last_error"] = None
        return ran
