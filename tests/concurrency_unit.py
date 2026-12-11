#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the daemon's request serialization (no emulator).

    tests/concurrency_unit.py

The HTTP transport is a ThreadingHTTPServer, and the socket loop, the campaign,
payload and C2 runners all reach ``Daemon.handle()`` on their own threads. Three
properties must hold, and this checks each with a probe handler injected into a
host daemon (no radio, no sockets opened):

  1. state-changing ops are serialized — or two ``module.start`` both pass the
     module's ``running()`` check and double-start it (two monitor vifs on one
     radio), and a start racing a stop leaves a radio half-configured;
  2. a read-only op is NOT serialized behind a write — or the UIs' polling
     stalls whenever a module is starting;
  3. a state-changing op that re-enters ``handle()`` on the same thread (a
     campaign/payload step does) must not deadlock — i.e. the lock is reentrant.

Pure, standard library, under a second.
"""
import pathlib
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import daemon as dmod                  # noqa: E402


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


def main():
    c = Checks()
    with tempfile.TemporaryDirectory(prefix="pom-conc-") as tmp:
        d = dmod.Daemon(sock=str(pathlib.Path(tmp) / "api.sock"), state_dir=tmp)
        # shadow the class maps so the probe ops stay local to this test
        d.HANDLERS = dict(dmod.Daemon.HANDLERS)
        d.OPEN_OPS = set(dmod.Daemon.OPEN_OPS)

        # 1. two state-changing ops never overlap (the double-start race)
        st = {"now": 0, "max": 0}
        g = threading.Lock()

        def probe(core, req):
            with g:
                st["now"] += 1
                st["max"] = max(st["max"], st["now"])
            time.sleep(0.03)                 # force overlap if not serialized
            with g:
                st["now"] -= 1
            return {"ok": True}

        d.HANDLERS["zz.write"] = probe       # not in OPEN_OPS -> a write
        ts = [threading.Thread(target=d.handle, args=({"op": "zz.write"},),
                               kwargs={"authenticated": True}) for _ in range(6)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(timeout=5)
        c("state-changing ops are serialized (no two run at once)",
          st["max"] == 1, f"max concurrency was {st['max']}")

        # 2. a read-only op is not held behind a long in-flight write
        rel = threading.Event()
        d.HANDLERS["zz.slow"] = lambda core, req: (rel.wait(timeout=2),
                                                   {"ok": True})[1]
        d.HANDLERS["zz.read"] = lambda core, req: {"ok": True}
        d.OPEN_OPS.add("zz.read")            # a read -> skips the lock
        w = threading.Thread(target=d.handle, args=({"op": "zz.slow"},),
                             kwargs={"authenticated": True})
        w.start()
        time.sleep(0.05)                     # let the write take the lock
        t0 = time.monotonic()
        r = d.handle({"op": "zz.read"})      # open op, no token needed
        elapsed = time.monotonic() - t0
        rel.set()
        w.join(timeout=2)
        c("a read-only op does not wait behind an in-flight write",
          r.get("ok") is True and elapsed < 0.5, f"read took {elapsed:.3f}s")

        # 3. a state-changing op that re-enters handle() on the same thread does
        #    not deadlock (RLock) — a campaign/payload step is exactly this
        d.HANDLERS["zz.inner"] = lambda core, req: {"ok": True, "inner": True}
        d.HANDLERS["zz.outer"] = lambda core, req: core.handle(
            {"op": "zz.inner"}, authenticated=True)
        done = {}
        rt = threading.Thread(target=lambda: done.update(
            d.handle({"op": "zz.outer"}, authenticated=True)))
        rt.start()
        rt.join(timeout=2)
        c("a reentrant state-changing call does not deadlock",
          not rt.is_alive() and done.get("inner") is True,
          "still running (deadlock?)" if rt.is_alive() else repr(done))

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed, 3 checks")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
