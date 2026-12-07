#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the signal tracker (no radio).

    tests/tracker_unit.py

The tracker's worth is its signal maths, so that is what we test: involves() /
observe_signal() pick the target's frames (and their RSSI) out of the stream, and
the rolling stats — smoothed value, min/max, and the warmer/colder trend — fold a
sequence of samples the way a walk-down would see them. Plus strength_pct's
mapping, trend_of's thresholds, config validation and the no-target guard. Frames
are built directly (no radiotap bytes needed). Standard library, well under a sec.
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import dot11                            # noqa: E402
from pomegranate import tracker as tr                    # noqa: E402
from pomegranate.module import ModuleError               # noqa: E402

T = "aa:bb:cc:11:22:33"


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


class FakeCore:
    def __init__(self, state_dir="/tmp/pom-trk"):
        self.state_dir = state_dir

    def log_event(self, **k):
        pass


def frame(signal=-60, a1=None, a2=None, a3=None, ok=True):
    f = dot11.Frame()
    f.ok = ok
    f.signal = signal
    f.addr1, f.addr2, f.addr3 = a1, a2, a3
    return f


def main():
    c = Checks()

    # --- involves ----------------------------------------------------------
    c("involves: the target as the transmitter (addr2)",
      tr.involves(frame(a2=T), T) is True)
    c("involves: the target as addr1 or addr3, case-insensitive",
      tr.involves(frame(a1=T.upper()), T) and tr.involves(frame(a3=T), T))
    c("involves: an unrelated frame is not the target",
      tr.involves(frame(a1="00:11:22:33:44:55", a2="66:77:88:99:aa:bb"), T) is False)
    c("involves: an empty target matches nothing", tr.involves(frame(a1=T), "") is False)

    # --- observe_signal ----------------------------------------------------
    c("observe_signal returns the RSSI of the target's frame",
      tr.observe_signal(frame(signal=-57, a2=T), T) == -57)
    c("observe_signal ignores a frame without the target",
      tr.observe_signal(frame(signal=-57, a2="de:ad:be:ef:00:01"), T) is None)
    c("observe_signal ignores a frame with no signal field",
      tr.observe_signal(frame(signal=None, a2=T), T) is None)
    c("observe_signal ignores a frame that did not parse",
      tr.observe_signal(frame(signal=-57, a2=T, ok=False), T) is None)

    # --- strength_pct ------------------------------------------------------
    c("strength_pct maps the dBm range to 0..100",
      tr.strength_pct(-90) == 0 and tr.strength_pct(-30) == 100
      and tr.strength_pct(-60) == 50)
    c("strength_pct clamps out-of-range and None",
      tr.strength_pct(-120) == 0 and tr.strength_pct(0) == 100
      and tr.strength_pct(None) == 0)

    # --- trend_of ----------------------------------------------------------
    c("trend_of: too few samples is unknown", tr.trend_of([-70, -69]) == "—")
    c("trend_of: a rising signal reads closer",
      tr.trend_of([-80, -78, -72, -66, -60]) == "closer")
    c("trend_of: a falling signal reads farther",
      tr.trend_of([-55, -60, -66, -72, -80]) == "farther")
    c("trend_of: a flat signal reads steady",
      tr.trend_of([-66, -67, -66, -65, -66]) == "steady")

    # --- the rolling stats (_ingest) --------------------------------------
    m = tr.Tracker(FakeCore())
    c("tracker declares: both sides, needs audit, transmits nothing",
      m.SIDE == "both" and m.INTERFACES == ("audit",) and m.TRANSMITS is False
      and m.describe()["name"] == "tracker")
    m._target = T
    for s in [-80, -78, -74, -70, -64, -60]:
        m._ingest(s)
    st = m.status()
    c("stats track samples, last, min and max",
      st["samples"] == 6 and st["last"] == -60 and st["min"] == -80
      and st["max"] == -60, st)
    c("the smoothed value trails the latest sample but leads the oldest",
      -80 < st["smoothed"] <= -60, st["smoothed"])
    c("a closing walk reads as closer, with rising strength",
      st["trend"] == "closer" and st["strength"] == tr.strength_pct(st["smoothed"])
      and st["strength"] > tr.strength_pct(-80), st)
    c("the history is kept for the live view",
      len(st["history"]) == 6 and st["history"][-1]["rssi"] == -60)

    # the history is capped so a long track cannot grow without bound
    for s in range(200):
        m._ingest(-70)
    c("the history is bounded to the live window",
      len(m.status()["history"]) == tr._HISTORY)

    # --- config validation + the no-target guard --------------------------
    m2 = tr.Tracker(FakeCore())
    try:
        m2.configure(target="not-a-mac"); c("configure rejects a bad target MAC", False)
    except ModuleError:
        c("configure rejects a bad target MAC", True)
    try:
        m2.configure(target=T, channel="six"); c("configure rejects a bad channel", False)
    except ModuleError:
        c("configure rejects a bad channel", True)
    m2.configure(target=T, channel=36)
    c("configure accepts a valid target and channel",
      m2._target == T and m2._channel == 36)
    try:
        tr.Tracker(FakeCore()).start(); c("start with no target is refused", False)
    except ModuleError as e:
        c("start with no target is refused", "no target" in str(e))

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
