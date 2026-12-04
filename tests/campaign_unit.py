#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host checks for campaigns (no emulator).

    tests/campaign_unit.py

campaign.plan / templates are pure; campaign.Runner drives a template through
callbacks the core supplies (execute an op, build the report, deliver it, log).
These checks cover the step plan, the runner's ordered start/dwell/stop/report/
deliver sequence (run inline with fakes and duration 0), the guards, and the core
ops (campaigns open; campaign.start/stop gated, needing an engagement).
Standard library only; well under a second.
"""
import pathlib
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import campaign                      # noqa: E402
from pomegranate import daemon as dmod                # noqa: E402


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

    # 1. the step plan: start in order, stop in reverse, a duration
    p = campaign.plan("blue-watch")
    c("plan() starts the modules in order and stops them in reverse",
      [s["name"] for s in p["start"]] == ["recon", "apwatch", "deauthwatch"]
      and [s["name"] for s in p["stop"]] == ["deauthwatch", "apwatch", "recon"]
      and all(s["op"] == "module.start" for s in p["start"])
      and all(s["op"] == "module.stop" for s in p["stop"])
      and p["duration"] == 300, f"p={p}")
    c("plan() of an unknown template is None, and the catalogue lists them",
      campaign.plan("nope") is None
      and {t["name"] for t in campaign.templates()}
      >= {"recon", "blue-watch", "assess"})

    # 2. the runner's full sequence (inline, duration 0, with fakes)
    calls, logs, delivered = [], [], []
    runner = campaign.Runner(
        execute=lambda step: calls.append(step) or {"ok": True},
        report_fn=lambda: {"summary": {"events": 4, "captures": {"portal": 1}},
                           "generated": "g"},
        deliver_fn=lambda url: delivered.append(url) or {"ok": True},
        log_fn=lambda **kw: logs.append(kw))
    runner.start("blue-watch", duration=0, deliver_url="http://c/intake",
                 block=True)
    st = runner.status()
    c("the runner runs start -> dwell -> stop -> report -> deliver, in order",
      [(s["op"], s["name"]) for s in calls] == [
          ("module.start", "recon"), ("module.start", "apwatch"),
          ("module.start", "deauthwatch"), ("module.stop", "deauthwatch"),
          ("module.stop", "apwatch"), ("module.stop", "recon")]
      and delivered == ["http://c/intake"]
      and st["state"] == "done" and st["report"]["events"] == 4,
      f"calls={len(calls)} delivered={delivered} st={st.get('state')}")
    c("the campaign start and done are logged",
      any(l["event"] == "campaign.start" for l in logs)
      and any(l["event"] == "campaign.done" for l in logs), f"logs={logs}")

    # 3. no deliver without a URL; and no report means no delivery
    d2 = []
    r2 = campaign.Runner(lambda s: {"ok": True}, lambda: None,
                         lambda u: d2.append(u), lambda **k: None)
    r2.start("recon", duration=0, block=True)
    c("with no engagement (report None) nothing is delivered and state is done",
      d2 == [] and r2.status()["state"] == "done"
      and r2.status()["report"] is None)

    # 4. guards: unknown template, and already-running
    raised = 0
    try:
        campaign.Runner(lambda s: None, lambda: None, lambda u: None,
                        lambda **k: None).start("nope")
    except ValueError:
        raised += 1
    busy = campaign.Runner(lambda s: None, lambda: None, lambda u: None,
                           lambda **k: None)
    busy._state["state"] = "running"
    try:
        busy.start("recon")
    except ValueError:
        raised += 1
    c("start() refuses an unknown template and a second concurrent run",
      raised == 2, f"raised={raised}")

    # 5. the core ops: campaigns open, campaign.start/stop gated + need engagement
    with tempfile.TemporaryDirectory() as tmp:
        d = dmod.Daemon(sock=str(pathlib.Path(tmp) / "s.sock"), state_dir=tmp)
        cs = d.handle({"op": "campaigns"}, authenticated=False)
        c("campaigns is an open op listing the templates and the idle state",
          cs["ok"] and len(cs["templates"]) >= 3
          and cs["status"]["state"] == "idle", f"cs_keys={sorted(cs)}")
        no = d.handle({"op": "campaign.start", "name": "recon"},
                      authenticated=False)
        c("campaign.start is gated (refused without auth)",
          no.get("ok") is False and no.get("auth") is True)
        noeng = d.handle({"op": "campaign.start", "name": "recon"},
                         authenticated=True)
        c("campaign.start needs an active engagement",
          noeng.get("ok") is False and "engagement" in (noeng.get("error") or ""))
        d.handle({"op": "engagement.open", "name": "camp",
                  "authorization": "SOW-CAMP"}, authenticated=True)
        started = d.handle({"op": "campaign.start", "name": "recon",
                            "duration": 0}, authenticated=True)
        c("campaign.start runs the template (gated, with an engagement)",
          started.get("ok") is True and started.get("campaign") == "recon",
          f"started={started}")
        # it runs in a thread; duration 0 -> it finishes quickly
        for _ in range(40):
            if d._campaign.status()["state"] == "done":
                break
            time.sleep(0.05)
        c("the campaign reaches the done state",
          d._campaign.status()["state"] == "done",
          f"state={d._campaign.status()['state']}")
        stop = d.handle({"op": "campaign.stop"}, authenticated=True)
        c("campaign.stop is gated and answers", stop.get("ok") is True)

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
