#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Host checks for the blue deauth-flood detector (no emulator, under a second).

Covers the two pure halves and the module's sweep/alert logic:
 - recon.Picture records the deauth/disassoc frames it hears per BSS, within a
   window (old frames age out), classifying broadcast vs targeted;
 - deauthdetect.analyze thresholds that into a high `deauth-flood` finding, and
   leaves a stray deauth or a below-threshold burst alone;
 - the deauthwatch module sweeps recon's table, logs each new flood once
   (de-duped), and describes itself blue / no-radio / no-transmit.

Builds real deauth/disassoc frames and parses them with POMEGRANATE's own dot11,
so the recon recording path is exercised end to end. Standard library only.
"""
import pathlib
import struct
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from pomegranate import deauthdetect, deauthwatch, dot11, recon   # noqa: E402
from pomegranate.module import ModuleError                        # noqa: E402

RT = b"\x00\x00\x08\x00\x00\x00\x00\x00"        # a bare radiotap header
BCAST = "ff:ff:ff:ff:ff:ff"
AP = "02:00:00:50:4f:4d"


def _m(s):
    return bytes(int(x, 16) for x in s.split(":"))


def frame(bssid, target, src, kind="deauth", reason=7):
    """a parsed deauth (0x00c0) or disassoc (0x00a0) frame: target=addr1 (the
    receiver, broadcast for a whole-BSS flood), src=addr2, bssid=addr3"""
    fc = 0x00C0 if kind == "deauth" else 0x00A0
    body = (struct.pack("<HH", fc, 0) + _m(target) + _m(src) + _m(bssid) +
            struct.pack("<H", 0) + struct.pack("<H", reason))
    return dot11.parse(RT + body)


class FakeCore:
    def __init__(self, picture):
        self._picture = picture
        self.events = []

    def recon_picture(self):
        return self._picture

    def log_event(self, **fields):
        self.events.append(fields)


def flood_picture(bssid, n, target=BCAST, src=None, now=1000, kind="deauth"):
    p = recon.Picture()
    for _ in range(n):
        p.update(frame(bssid, target, src or bssid, kind), now=now)
    return p


def main():
    checks = []

    def c(name, cond, detail=""):
        checks.append((name, bool(cond), detail))

    # --- recon.Picture records deauths -------------------------------------
    snap = flood_picture(AP, 30).snapshot(now=1000)
    dt = snap["deauths"]
    c("a broadcast deauth flood is recorded against its BSS",
      len(dt) == 1 and dt[0]["bssid"] == AP and dt[0]["count"] == 30 and
      dt[0]["broadcast"] is True and dt[0]["targets"] == [] and
      dt[0]["sources"] == [AP] and dt[0]["window"] == recon.DEAUTH_WINDOW,
      f"dt={dt}")

    # a deauth/disassoc frame is NOT mistaken for a station or an AP
    c("a deauth frame adds no access point and no station",
      snap["access_points"] == [] and snap["stations"] == [], f"snap={snap}")

    # the window: recent frames count, older ones age out of the view
    p2 = flood_picture(AP, 25, now=2000)
    c("deauths within the window are counted",
      p2.snapshot(now=2005)["deauths"][0]["count"] == 25)
    c("deauths past the window age out of the picture",
      p2.snapshot(now=int(2000 + recon.DEAUTH_WINDOW + 5))["deauths"] == [],
      f'{p2.snapshot(now=2020)["deauths"]}')

    # targeted (not broadcast) flood records the client
    client = "06:11:22:33:44:55"
    dt3 = flood_picture(AP, 22, target=client).snapshot(now=1000)["deauths"][0]
    c("a targeted deauth flood records the client, not broadcast",
      dt3["broadcast"] is False and dt3["targets"] == [client] and
      dt3["count"] == 22, f"dt3={dt3}")

    # both frame kinds are recorded
    p4 = recon.Picture()
    p4.update(frame(AP, BCAST, AP, "deauth"), now=4000)
    p4.update(frame(AP, BCAST, AP, "disassoc"), now=4000)
    c("both deauth and disassoc are recorded for the BSS",
      set(p4.snapshot(now=4000)["deauths"][0]["kinds"]) == {"deauth",
                                                            "disassoc"})

    # --- deauthdetect.analyze ---------------------------------------------
    c("a lone deauth (a client leaving) is not a flood",
      deauthdetect.analyze(p4.snapshot(now=4000)["deauths"]) == [])

    below = flood_picture(AP, deauthdetect.FLOOD_COUNT - 1, now=5000)
    c("a burst just below the threshold is not flagged",
      deauthdetect.analyze(below.snapshot(now=5000)["deauths"]) == [])

    fnd = deauthdetect.analyze(dt and [dt[0]])
    c("a deauth flood is one high deauth-flood finding (broadcast)",
      len(fnd) == 1 and fnd[0]["kind"] == "deauth-flood" and
      fnd[0]["severity"] == "high" and fnd[0]["bssid"] == AP and
      fnd[0]["count"] == 30 and fnd[0]["broadcast"] is True and
      fnd[0]["rate"] > 0, f"fnd={fnd}")

    # heaviest flood first
    p6 = recon.Picture()
    for _ in range(25):
        p6.update(frame("02:00:00:00:00:aa", BCAST, "02:00:00:00:00:aa"),
                  now=6000)
    for _ in range(40):
        p6.update(frame("02:00:00:00:00:bb", BCAST, "02:00:00:00:00:bb"),
                  now=6000)
    order = [x["bssid"] for x in
             deauthdetect.analyze(p6.snapshot(now=6000)["deauths"])]
    c("findings are sorted heaviest first",
      order == ["02:00:00:00:00:bb", "02:00:00:00:00:aa"], f"order={order}")

    # --- the deauthwatch module -------------------------------------------
    core = FakeCore(flood_picture(AP, 30).snapshot(now=1000))
    dw = deauthwatch.DeauthWatch(core)
    dw._sweep()
    st = dw.status()
    c("a sweep flags the flood, alerts once, and reports it",
      st["findings"] == 1 and st["worst"] == "high" and st["deauth_bss"] == 1
      and st["sweeps"] == 1 and len(core.events) == 1 and
      core.events[0]["event"] == "deauthwatch.alert" and
      core.events[0]["bssid"] == AP and core.events[0]["severity"] == "high",
      f"st={st} events={core.events}")
    dw._sweep()
    st = dw.status()
    c("a repeat sweep de-dups the alert (one event, two sweeps)",
      len(core.events) == 1 and st["sweeps"] == 2 and st["findings"] == 1,
      f"st={st} events={core.events}")

    d = deauthwatch.DeauthWatch(core).describe()
    c("deauthwatch describes itself blue, no interface, no transmit",
      d["side"] == "blue" and d["interfaces"] == [] and
      d["transmits"] is False, f"describe={d}")

    class NoRecon:
        def recon_picture(self):
            return None

        def log_event(self, **f):
            pass

    try:
        deauthwatch.DeauthWatch(NoRecon()).start()
        c("start is refused when recon is not available", False, "no raise")
    except ModuleError:
        c("start is refused when recon is not available", True)

    failed = [n for n, good, _ in checks if not good]
    for n, good, detail in checks:
        print(f"  {'ok ' if good else 'XX '}{n}"
              + (f"  [{detail}]" if not good else ""))
    print(f"{'PASS' if not failed else 'FAIL'}: {len(failed)} failed, "
          f"{len(checks)} checks")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
