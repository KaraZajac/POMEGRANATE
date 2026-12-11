# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""On-device payloads: operator-authored automation scripts.

A payload is a small text script — one command per line, each an API op with its
args, plus ``WAIT`` to pause — that the core runs through **its own gated API**,
so the scope and transmit gates still apply and a payload can do nothing the
operator could not do by hand. It is the scriptable automation Hak5's DuckyScript
gives the Pager, in POMEGRANATE's own terms: the commands are the ops ``pomctl``
and the web UI already use.

``parse`` is pure (host-tested). The ``Runner`` executes the steps through a
callback the core supplies, honouring ``WAIT``, in a background thread with a
status. Running a payload is a **gated** op, and each step is dispatched
authenticated — so a payload can drive the gated ops, but every one still passes
the core's own checks.

Grammar (one command per line; ``#`` and blank lines ignored):

    <op> [key=value ...]     run API op <op> with the args (a value becomes an
                             int / float / bool when it looks like one, else a
                             string)
    WAIT <seconds>           pause for <seconds> (a float)
"""
import pathlib
import threading
import time


class PayloadError(ValueError):
    """a payload could not be parsed"""


def payload_dir(state_dir):
    return pathlib.Path(state_dir) / "payloads"


def available(state_dir):
    """the payload names present (``*.payload``), sorted"""
    d = payload_dir(state_dir)
    if not d.is_dir():
        return []
    return sorted(p.stem for p in d.glob("*.payload"))


def load(state_dir, name):
    """the text of payload @name, or raise OSError. @name must be a bare payload
    name, as ``available()`` lists it — not a path. A separator, an absolute
    path or a ``..`` is rejected, so a name from the gated API or (via the C2
    agent's ``payload`` task) a remote server cannot escape the payloads dir and
    read an arbitrary ``.payload`` file."""
    name = str(name)
    if name in ("", ".", "..") or name != pathlib.Path(name).name:
        raise OSError(f"invalid payload name: {name!r}")
    return (payload_dir(state_dir) / f"{name}.payload").read_text()


def _coerce(v):
    low = v.lower()
    if low in ("true", "false"):
        return low == "true"
    try:
        return int(v)
    except ValueError:
        pass
    try:
        return float(v)
    except ValueError:
        return v


def parse(text):
    """a payload's text to a list of steps: ``{"op", "args"}`` or ``{"wait"}``.
    Pure; raises PayloadError on a bad line."""
    steps = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if parts[0].upper() == "WAIT":
            if len(parts) != 2:
                raise PayloadError(f"line {n}: WAIT needs exactly one number")
            try:
                secs = float(parts[1])
            except ValueError:
                raise PayloadError(f"line {n}: WAIT not a number: {parts[1]!r}")
            if secs < 0:
                raise PayloadError(f"line {n}: WAIT must be >= 0")
            steps.append({"wait": secs})
            continue
        args = {}
        for tok in parts[1:]:
            if "=" not in tok:
                raise PayloadError(f"line {n}: expected key=value, got {tok!r}")
            k, v = tok.split("=", 1)
            args[k] = _coerce(v)
        steps.append({"op": parts[0], "args": args})
    return steps


class Runner:
    """runs one payload at a time through the core's callbacks.

    @execute(op_dict) -> run one API op and return its reply;
    @log_fn(**kw)     -> append an event to the engagement log.
    """

    def __init__(self, execute, log_fn):
        self.execute = execute
        self.log_fn = log_fn
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self._state = {"state": "idle", "name": None, "phase": None,
                       "started": None, "error": None}

    def running(self):
        return self._state["state"] == "running"

    def status(self):
        with self._lock:
            return dict(self._state)

    def _set(self, **kw):
        with self._lock:
            self._state.update(kw)

    def run(self, name, steps, block=False):
        """begin a payload. Raises ValueError if one is already running."""
        if self.running():
            raise ValueError("a payload is already running")
        self._stop.clear()
        self._set(state="running", name=name, phase="starting",
                  started=time.time(), error=None)
        if block:
            self._run(name, steps)
        else:
            self._thread = threading.Thread(target=self._run,
                                            args=(name, steps), daemon=True)
            self._thread.start()

    def _run(self, name, steps):
        try:
            self.log_fn(event="payload.start", name=name, steps=len(steps))
            for i, step in enumerate(steps):
                if self._stop.is_set():
                    break
                if "wait" in step:
                    self._set(phase=f"{i + 1}/{len(steps)}: wait {step['wait']}s")
                    self._stop.wait(step["wait"])
                else:
                    self._set(phase=f"{i + 1}/{len(steps)}: {step['op']}")
                    self.execute({"op": step["op"], **step["args"]})
            self.log_fn(event="payload.done", name=name)
            self._set(state="done", phase="done")
        except Exception as ex:
            self._set(state="done", phase="error", error=str(ex))
            self.log_fn(event="payload.error", name=name, error=str(ex))

    def stop(self):
        if not self.running():
            return False
        self._stop.set()
        return True
