#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the active client scanner (loopback only).

    tests/clientscan_unit.py

The scan is a real TCP connect sweep, so we test it for real on loopback: bind a
couple of listeners (open ports) and reserve a closed port, and confirm scan_host
sees exactly the open ones. Then the module: it is a transmitter, so it must pass
the core's authorize_transmit for every target — a target the scope refuses is
recorded as refused and never scanned, while an in-scope one is scanned, its open
ports logged and written to the evidence file. Plus the config validation and the
no-targets guard. Standard library; about a second (short connect timeouts).
"""
import pathlib
import socket
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import clientscan as cs                 # noqa: E402
from pomegranate.module import ModuleError               # noqa: E402


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


class FakeCore:
    """the core slice a module touches, with a programmable transmit gate"""

    def __init__(self, state_dir, allow=True, reason="in scope"):
        self.state_dir = state_dir
        self.events = []
        self.gate_calls = []
        self._allow = allow
        self._reason = reason

    def authorize_transmit(self, kind, value, module=None):
        self.gate_calls.append((kind, value, module))
        allow = self._allow(value) if callable(self._allow) else self._allow
        return (True, "in scope") if allow else (False, self._reason)

    def log_event(self, **fields):
        self.events.append(fields)


def open_listener():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    s.listen(8)
    return s, s.getsockname()[1]


def a_closed_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()                       # now (very likely) refused, not timed out
    return port


def wait_idle(m, timeout=5):
    end = time.time() + timeout
    while m.running() and time.time() < end:
        time.sleep(0.02)
    return not m.running()


def main():
    c = Checks()

    l1, p1 = open_listener()
    l2, p2 = open_listener()
    closed = a_closed_port()
    try:
        # --- scan_host (pure connect sweep) --------------------------------
        found = cs.scan_host("127.0.0.1", [p1, closed, p2], timeout=0.4)
        c("scan_host finds the open ports and not the closed one",
          sorted(found) == sorted([p1, p2]), f"found={found} (open {p1},{p2}; closed {closed})")
        c("scan_host on an all-closed set returns empty",
          cs.scan_host("127.0.0.1", [closed], timeout=0.3) == [])
        c("scan_host honours a stop() signal (scans nothing once set)",
          cs.scan_host("127.0.0.1", [p1, p2], timeout=0.3, stop=lambda: True) == [])

        # --- ports / targets parsing --------------------------------------
        c("ports default to the built-in set when unset",
          cs._ports_arg(None) == list(cs.DEFAULT_PORTS))
        c("ports parse from a comma string", cs._ports_arg("22,80,443") == [22, 80, 443])
        try:
            cs._ports_arg("22,70000"); c("ports reject out-of-range", False)
        except ModuleError:
            c("ports reject out-of-range", True)
        c("port_name maps well-known ports", cs.port_name(22) == "ssh" and cs.port_name(445) == "smb")

        # --- the module: config validation + the no-targets guard ---------
        with tempfile.TemporaryDirectory() as td:
            m = cs.ClientScan(FakeCore(td))
            c("clientscan declares: red, transmits (it is an active probe)",
              m.SIDE == "red" and m.TRANSMITS is True and m.describe()["name"] == "clientscan")
            try:
                m.configure(targets="10.0.0.1,not-an-ip"); c("configure rejects a bad target IP", False)
            except ModuleError:
                c("configure rejects a bad target IP", True)
            try:
                m.start(); c("start with no targets is refused", False)
            except ModuleError as e:
                c("start with no targets is refused", "no targets" in str(e))

        # --- the transmit gate: an in-scope target is scanned ------------
        with tempfile.TemporaryDirectory() as td:
            core = FakeCore(td, allow=True)
            m = cs.ClientScan(core)
            m.configure(targets="127.0.0.1", ports=f"{p1},{closed}", timeout=0.4)
            m.start()
            c("an in-scope scan runs and finishes", wait_idle(m))
            res = {r["ip"]: r for r in m.results()}
            r = res.get("127.0.0.1", {})
            openp = [o["port"] for o in r.get("open", [])]
            c("the gate was asked for the target as a net rule",
              ("net", "127.0.0.1", "clientscan") in core.gate_calls)
            c("the in-scope target is scanned and its open port recorded",
              r.get("state") == "scanned" and p1 in openp and closed not in openp, r)
            disk = (pathlib.Path(td) / "captures" / "clientscan.jsonl").read_text()
            c("the result is written to the evidence file", "127.0.0.1" in disk and str(p1) in disk)
            c("the result is stamped into the engagement log",
              any(e.get("event") == "clientscan.result" and e.get("client") == "127.0.0.1"
                  for e in core.events))

        # --- the transmit gate: an out-of-scope target is refused --------
        with tempfile.TemporaryDirectory() as td:
            core = FakeCore(td, allow=False, reason="out of scope")
            m = cs.ClientScan(core)
            m.configure(targets="127.0.0.1", ports=f"{p1}", timeout=0.4)
            m.start()
            c("an out-of-scope scan finishes", wait_idle(m))
            r = {x["ip"]: x for x in m.results()}.get("127.0.0.1", {})
            c("a refused target is recorded refused and never scanned",
              r.get("state") == "refused" and r.get("open") == [], r)
            c("a refused target writes no evidence and logs no result",
              not (pathlib.Path(td) / "captures" / "clientscan.jsonl").exists()
              and not any(e.get("event") == "clientscan.result" for e in core.events))
    finally:
        l1.close(); l2.close()

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
