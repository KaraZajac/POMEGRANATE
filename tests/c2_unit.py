#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host checks for the fleet C2 agent (no emulator).

    tests/c2_unit.py

c2.Agent beacons the device status to a self-hosted C2 and runs the bounded tasks
it returns. These checks drive check_in() against a loopback C2: the beacon body
(device + status + Bearer secret), running only the bounded task set, the state
update, and reporting prior results next round; plus the core ops (c2 open and
secret-free; c2.enroll/unenroll gated; the bounded dispatch). Stdlib only.
"""
import http.server
import json
import pathlib
import sys
import tempfile
import threading

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import c2                             # noqa: E402
from pomegranate import daemon as dmod                 # noqa: E402


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


def c2_server(tasks):
    """a loopback C2 that records each check-in and returns @tasks"""
    seen = []

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            seen.append({"body": json.loads(self.rfile.read(n) or b"{}"),
                         "auth": self.headers.get("Authorization")})
            b = json.dumps({"tasks": tasks}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1], seen


def main():
    c = Checks()

    # 1. enroll validates the URL
    agent = c2.Agent(lambda t: {"ok": True}, lambda: {"ok": True}, lambda **k: None)
    raised = False
    try:
        agent.enroll("ftp://nope", "d", "s", start=False)
    except ValueError:
        raised = True
    c("enroll rejects a non-http(s) url", raised and not agent.enrolled())

    # 2. check_in beacons status and runs ONLY the bounded tasks
    srv, port, seen = c2_server([{"task": "report", "url": "http://x/y"},
                                 {"task": "bogus-not-allowed"}])
    try:
        ran = []
        a = c2.Agent(execute_task=lambda t: ran.append(t) or {"ok": True},
                     status_fn=lambda: {"ok": True, "version": "t"},
                     log_fn=lambda **k: None)
        a.enroll(f"http://127.0.0.1:{port}/checkin", "dev1", "sekret",
                 start=False)
        n = a.check_in()
        c("check_in beacons device + status + Bearer secret, runs bounded tasks only",
          n == 1 and len(seen) == 1 and seen[0]["body"]["device"] == "dev1"
          and seen[0]["body"]["status"]["version"] == "t"
          and seen[0]["auth"] == "Bearer sekret"
          and [t["task"] for t in ran] == ["report"], f"n={n} ran={ran}")
        st = a.status()
        c("the check-in updates the agent state",
          st["tasks_run"] == 1 and st["last_checkin"] and st["enrolled"]
          and "secret" not in st, f"st={st}")
        a.check_in()
        res = seen[-1]["body"]["results"]
        c("the next check-in reports the prior task results",
          res and res[0]["task"] == "report" and res[0]["ok"] is True,
          f"results={res}")
    finally:
        srv.shutdown()
        srv.server_close()

    # 3. the core ops + the bounded task dispatch
    srv2, port2, _ = c2_server([])
    try:
        with tempfile.TemporaryDirectory() as tmp:
            d = dmod.Daemon(sock=str(pathlib.Path(tmp) / "s.sock"),
                            state_dir=tmp)
            r = d.handle({"op": "c2"}, authenticated=False)
            c("c2 is an open op, starts not enrolled, never exposes the secret",
              r["ok"] and r["enrolled"] is False and "secret" not in r, f"r={r}")
            no = d.handle({"op": "c2.enroll",
                           "url": f"http://127.0.0.1:{port2}/ci"},
                          authenticated=False)
            c("c2.enroll is gated (refused without auth)",
              no.get("ok") is False and no.get("auth") is True)
            ok = d.handle({"op": "c2.enroll",
                           "url": f"http://127.0.0.1:{port2}/ci",
                           "device": "d1", "secret": "x", "interval": 60},
                          authenticated=True)
            c("c2.enroll enrols the device (gated)",
              ok["ok"] and ok["status"]["enrolled"] is True, f"ok={ok}")
            un = d.handle({"op": "c2.unenroll"}, authenticated=True)
            c("c2.unenroll stops it (gated)",
              un["ok"] and un["status"]["enrolled"] is False)
            c("the C2 task dispatch is bounded (stop ok; unknown refused)",
              d._c2_task({"task": "stop"}).get("ok") is True
              and d._c2_task({"task": "nope"}).get("ok") is False,
              "dispatch not bounded")
    finally:
        srv2.shutdown()
        srv2.server_close()

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
