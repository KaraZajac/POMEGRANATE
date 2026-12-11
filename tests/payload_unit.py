#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host checks for on-device payloads (no emulator).

    tests/payload_unit.py

payload.parse turns a script (one op per line, plus WAIT) into steps; the Runner
executes them through a callback. These checks cover the grammar and its errors,
value coercion, the runner's ordered run (inline, with fakes), and the core ops
(payloads open; payload.run / payload.stop gated, by name or inline text, with
bad-name and parse-error handling). Standard library only; well under a second.
"""
import pathlib
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import daemon as dmod               # noqa: E402
from pomegranate import payload                       # noqa: E402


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

    # 1. parse: ops with coerced args, WAIT, comments/blanks ignored
    steps = payload.parse(
        "# a survey payload\n"
        "module.start name=recon\n"
        "WAIT 0.5\n"
        "scope.add list=allow kind=channel value=36\n"
        "module.configure name=portal title=Hello enabled=true factor=1.5\n"
        "\n"
        "module.stop name=recon\n")
    c("parse yields ops + WAIT, with int/float/bool/string coercion",
      steps[0] == {"op": "module.start", "args": {"name": "recon"}}
      and steps[1] == {"wait": 0.5}
      and steps[2]["args"]["value"] == 36            # int
      and steps[3]["args"] == {"name": "portal", "title": "Hello",
                               "enabled": True, "factor": 1.5}
      and steps[4] == {"op": "module.stop", "args": {"name": "recon"}}
      and len(steps) == 5, f"steps={steps}")

    # 2. parse errors
    bad = 0
    for text in ["WAIT", "WAIT abc", "WAIT -3", "module.start name"]:
        try:
            payload.parse(text)
        except payload.PayloadError:
            bad += 1
    c("parse rejects bad WAIT and a bare key (no =)", bad == 4, f"bad={bad}")

    # 3. the runner executes the steps in order, honouring WAIT
    calls, logs = [], []
    r = payload.Runner(execute=lambda s: calls.append(s) or {"ok": True},
                       log_fn=lambda **kw: logs.append(kw))
    r.run("t", payload.parse("ping\nWAIT 0\nstatus\n"), block=True)
    c("the runner runs the ops in order and skips WAIT steps as pauses",
      [s["op"] for s in calls] == ["ping", "status"]
      and r.status()["state"] == "done"
      and any(l["event"] == "payload.start" for l in logs)
      and any(l["event"] == "payload.done" for l in logs),
      f"calls={calls} state={r.status()['state']}")
    busy = payload.Runner(lambda s: None, lambda **k: None)
    busy._state["state"] = "running"
    raised = False
    try:
        busy.run("x", [])
    except ValueError:
        raised = True
    c("run() refuses a second concurrent payload", raised)

    # 4. the core ops: payloads open; payload.run/stop gated, by name + inline
    with tempfile.TemporaryDirectory() as tmp:
        pdir = pathlib.Path(tmp) / "payloads"
        pdir.mkdir()
        (pdir / "ping.payload").write_text("ping\nWAIT 0\nping\n")
        # a .payload file OUTSIDE the payloads dir: a traversal name must not
        # reach it (the name can come from a remote C2's `payload` task)
        (pathlib.Path(tmp) / "secret.payload").write_text("status\n")
        d = dmod.Daemon(sock=str(pathlib.Path(tmp) / "s.sock"), state_dir=tmp)

        # load() confines the name to the payloads dir
        legit = payload.load(tmp, "ping")
        traversed = 0
        for bad in ("../secret", "../../etc/hosts", "/etc/hosts", "..", "a/b"):
            try:
                payload.load(tmp, bad)
            except OSError:
                traversed += 1
        c("payload.load reads a bare name but rejects any path/traversal name",
          "ping" in legit and traversed == 5, f"rejected={traversed}/5")
        tr = d.handle({"op": "payload.run", "name": "../secret"},
                      authenticated=True)
        c("payload.run refuses a traversal name (no file outside the dir)",
          tr.get("ok") is False and "no such payload" in (tr.get("error") or ""),
          f"tr={tr}")

        pls = d.handle({"op": "payloads"}, authenticated=False)
        c("payloads is an open op listing the on-device payloads",
          pls["ok"] and "ping" in pls["payloads"]
          and pls["status"]["state"] == "idle", f"pls={pls}")
        no = d.handle({"op": "payload.run", "name": "ping"}, authenticated=False)
        c("payload.run is gated (refused without auth)",
          no.get("ok") is False and no.get("auth") is True)
        run = d.handle({"op": "payload.run", "name": "ping"}, authenticated=True)
        c("payload.run runs a named payload (3 steps)",
          run.get("ok") is True and run.get("steps") == 3, f"run={run}")
        for _ in range(40):
            if d._payload.status()["state"] == "done":
                break
            time.sleep(0.05)
        c("the payload reaches done",
          d._payload.status()["state"] == "done")
        miss = d.handle({"op": "payload.run", "name": "nope"},
                        authenticated=True)
        c("an unknown payload name is refused",
          miss.get("ok") is False and "no such payload" in (miss.get("error") or ""))
        perr = d.handle({"op": "payload.run", "text": "WAIT abc"},
                        authenticated=True)
        c("an inline payload with a parse error is refused with the reason",
          perr.get("ok") is False and "WAIT" in (perr.get("error") or ""))
        inline = d.handle({"op": "payload.run", "text": "ping\n"},
                          authenticated=True)
        c("an inline payload text runs", inline.get("ok") is True
          and inline.get("payload") == "inline", f"inline={inline}")
        stop = d.handle({"op": "payload.stop"}, authenticated=True)
        c("payload.stop is gated and answers", stop.get("ok") is True)

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
