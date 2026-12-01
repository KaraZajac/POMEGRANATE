#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the uplink path (no emulator).

    tests/uplink_unit.py

Covers the logic the core uses to route a rogue AP's clients out: the uplink
ranking (wired preferred over 5G over Wi-Fi, a down link skipped), the plan
(active uplink, whether to forward, the metric per uplink), the parsing of the
kernel's default routes, the add-before-delete that re-prioritises a route, and
the forwarding switch. Pure logic — ``ip`` is stubbed — so it runs well under a
second and touches no real interfaces.
"""
import os
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import uplink                         # noqa: E402
from pomegranate import roles as roles_mod             # noqa: E402


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


class P:
    """a stand-in for subprocess.CompletedProcess"""
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


def rec(name, kind, up=True, operstate="up"):
    return {"name": name, "kind": kind, "up": up, "operstate": operstate}


def main():
    c = Checks()
    real_run = uplink._run

    # 1. ranking by interface kind: wired, then 5G, then Wi-Fi
    roles = {"end0": "uplink", "wwan0": "uplink", "wlan0": "uplink",
             "end1": "management"}
    recs = [rec("end0", "ethernet"), rec("wwan0", "wwan"),
            rec("wlan0", "wifi"), rec("end1", "ethernet")]
    r = uplink.rank(recs, roles.get)
    c("uplinks rank wired > 5G > Wi-Fi, with ascending metrics",
      [u["name"] for u in r] == ["end0", "wwan0", "wlan0"] and
      [u["metric"] for u in r] == [100, 201, 302], r)
    c("a non-uplink interface is not ranked",
      all(u["name"] != "end1" for u in r), r)

    # 2. same kind: a stable tiebreak by name, distinct metrics
    r2 = uplink.rank([rec("end1", "ethernet"), rec("end0", "ethernet")],
                     lambda n: "uplink")
    c("two uplinks of one kind tiebreak by name with distinct metrics",
      [(u["name"], u["metric"]) for u in r2] == [("end0", 100), ("end1", 101)],
      r2)

    # 3. the plan: active is the most-preferred live uplink; forwarding on
    p = uplink.plan(r)
    c("plan: active is the most-preferred uplink, forwarding on, metrics kept",
      p["active"] == "end0" and p["forward"] is True and
      p["metrics"] == {"end0": 100, "wwan0": 201, "wlan0": 302}, p)

    # 4. a down preferred uplink is skipped — the next live one is active
    rd = uplink.rank([rec("end0", "ethernet", up=False),
                      rec("wwan0", "wwan")], lambda n: "uplink")
    pd = uplink.plan(rd)
    c("a down preferred uplink is skipped; the next live one is active",
      pd["active"] == "wwan0" and pd["forward"] is True and
      pd["metrics"] == {"end0": 100, "wwan0": 201}, (rd, pd))

    # 5. no live uplink: nothing active, forwarding off
    pn = uplink.plan(uplink.rank([rec("end0", "ethernet", up=False)],
                                 lambda n: "uplink"))
    c("with no live uplink: nothing active and forwarding off",
      pn["active"] is None and pn["forward"] is False, pn)

    # 6. liveness: admin-up and not operationally down; unknown counts
    c("live when up and operstate up/unknown; not when down or lower-layer-down",
      uplink._live(rec("a", "ethernet", True, "up")) and
      uplink._live(rec("a", "wwan", True, "unknown")) and
      not uplink._live(rec("a", "ethernet", True, "down")) and
      not uplink._live(rec("a", "ethernet", False, "up")) and
      not uplink._live(rec("a", "ethernet", True, "lowerlayerdown")))

    # 7. parsing the kernel's default routes
    show = ("default via 10.9.1.254 dev end0 metric 100 \n"
            "default via 10.9.2.254 dev wwan0 \n"
            "10.9.1.0/24 dev end0 proto kernel scope link src 10.9.1.1\n")
    uplink._run = lambda args, timeout=10: P(0, show)
    rts = uplink.default_routes()
    c("default routes parse dev/gateway/metric; non-default lines ignored",
      len(rts) == 2 and rts[0] == {"raw": "default via 10.9.1.254 dev end0 "
                                   "metric 100", "dev": "end0",
                                   "gateway": "10.9.1.254", "metric": "100"} and
      rts[1]["dev"] == "wwan0" and rts[1]["metric"] is None, rts)

    # 8. apply_metrics: re-metric only what differs, add before delete
    show2 = ("default via 10.9.1.254 dev end0 metric 500\n"
             "default via 10.9.2.254 dev wwan0 metric 101\n"   # already wanted
             "default dev extra0 metric 7\n")                   # not an uplink
    calls = []

    def fake(args, timeout=10):
        if args[:3] == ["-4", "route", "show"]:
            return P(0, show2)
        calls.append(list(args))
        return P(0)
    uplink._run = fake
    ranked = [{"name": "end0", "kind": "ethernet", "live": True, "metric": 100},
              {"name": "wwan0", "kind": "wwan", "live": True, "metric": 101}]
    changed = uplink.apply_metrics(ranked)
    adds = [c_ for c_ in calls if c_[2] == "add"]
    dels = [c_ for c_ in calls if c_[2] == "del"]
    c("apply_metrics re-metrics the one route that differs (end0 500 -> 100)",
      adds == [["-4", "route", "add", "default", "via", "10.9.1.254",
                "dev", "end0", "metric", "100"]] and
      dels == [["-4", "route", "del", "default", "via", "10.9.1.254",
                "dev", "end0", "metric", "500"]], calls)
    c("apply_metrics adds the new route before deleting the old",
      calls.index(adds[0]) < calls.index(dels[0]), calls)
    c("apply_metrics leaves an already-correct route and a non-uplink alone",
      all("wwan0" not in c_ and "extra0" not in c_ for c_ in calls) and
      changed == [{"dev": "end0", "from": "500", "metric": 100, "ok": True,
                   "error": None}], (calls, changed))

    # 9. selected_dev: the kernel's chosen egress, or None
    uplink._run = lambda args, timeout=10: P(
        0, "1.1.1.1 via 10.9.1.254 dev end0 src 10.9.1.1 uid 0 \n    cache \n")
    sel = uplink.selected_dev()
    uplink._run = lambda args, timeout=10: P(2, "", "unreachable")
    none = uplink.selected_dev()
    c("selected_dev returns the egress device, or None when unreachable",
      sel == "end0" and none is None, (sel, none))
    uplink._run = real_run

    # 10. the forwarding switch round-trips
    fd, tmp = tempfile.mkstemp()
    os.close(fd)
    saved, uplink.IP_FORWARD = uplink.IP_FORWARD, tmp
    try:
        uplink.set_forward(True)
        on = uplink.read_forward()
        uplink.set_forward(False)
        off = uplink.read_forward()
    finally:
        uplink.IP_FORWARD = saved
        os.unlink(tmp)
    c("set_forward / read_forward round-trip", on == "1" and off == "0",
      (on, off))

    # 11. UPLINK is the role the module keys on (guards against a rename)
    c("the module keys on the uplink role", roles_mod.UPLINK == "uplink")

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
