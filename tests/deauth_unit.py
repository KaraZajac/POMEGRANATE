#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the deauth module (no emulator, no radio).

    tests/deauth_unit.py

Checks the frames it builds (parsed back by POMEGRANATE's own dot11 parser: a
broadcast flood and a targeted deauth, with the AP spoofed as source and BSSID),
its configure validation, and — the point — that it is scope-gated: start is
refused, before any radio work, with no engagement, a malformed MAC, or a BSSID
or client out of scope; and the gate logs the grant. Under a second.
"""
import pathlib
import struct
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import daemon, dot11                  # noqa: E402
from pomegranate.module import ModuleError            # noqa: E402

BSSID = "02:00:00:50:4f:4d"
CLIENT = "06:4f:4d:00:00:01"


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


def core():
    return daemon.Daemon(state_dir=tempfile.mkdtemp())


def refused(mod):
    try:
        mod.start()
        return None
    except ModuleError as e:
        return str(e)


def main():
    c = Checks()
    d = core()
    m = d._modules["deauth"]

    # 1. what it declares
    desc = m.describe()
    c("deauth declares: red, transmits, needs an audit radio",
      desc["side"] == "red" and desc["transmits"] is True and
      desc["interfaces"] == ["audit"], desc)

    # 2. a broadcast flood frame: deauth, AP spoofed as source and BSSID, to all
    m.configure(bssid=BSSID, reason=7)
    f = dot11.parse(m._frame())
    reason = struct.unpack("<H", m._frame()[-2:])[0]
    c("a broadcast deauth: kind, receiver broadcast, AP as source and BSSID, "
      "reason",
      f.ok and f.name == "deauth" and f.receiver == "ff:ff:ff:ff:ff:ff" and
      f.transmitter == BSSID and f.bssid == BSSID and reason == 7, repr(f))

    # 3. a targeted deauth aims at the one client
    m.configure(client=CLIENT)
    ft = dot11.parse(m._frame())
    c("a targeted deauth: the receiver is the client, the BSSID is the AP",
      ft.receiver == CLIENT and ft.bssid == BSSID, repr(ft))

    # 4. the sequence number advances frame to frame
    s1 = m._seq
    m._frame()
    c("the sequence number advances", m._seq == (s1 + 1) & 0xfff)

    # 5. configure validation
    rej = 0
    for bad in ({"interval": 0}, {"interval": -1}):
        try:
            m.configure(**bad)
        except ModuleError:
            rej += 1
    m.configure(channel="11", count="40")
    c("configure rejects a non-positive interval and coerces channel/count",
      rej == 2 and m._channel == 11 and m._count == 40, (rej, m._channel,
                                                         m._count))

    # 6. no BSSID, and a malformed MAC, are refused before any radio
    d6 = core()
    c("start without a BSSID is refused",
      "set a bssid" in (refused(d6._modules["deauth"]) or ""))
    m6 = d6._modules["deauth"]
    m6.configure(bssid="nonsense")
    c("a malformed BSSID is refused", "not a MAC" in (refused(m6) or ""))

    # 7. the scope gate: no engagement, and out-of-scope BSSID/client, refuse
    d7 = core()
    m7 = d7._modules["deauth"]
    m7.configure(bssid=BSSID)
    c("start with no engagement is refused by the gate",
      "no active engagement" in (refused(m7) or ""))

    d8 = core()
    d8.h_engagement_open({"name": "t", "authorization": "SOW"})
    d8.h_scope_add({"list": "allow", "kind": "bssid", "value": BSSID})
    m8 = d8._modules["deauth"]
    m8.configure(bssid="aa:bb:cc:dd:ee:ff")             # not in scope
    out = refused(m8)
    m8.configure(bssid=BSSID, client="aa:bb:cc:00:00:01")  # client not in scope
    out_client = refused(m8)
    ok_in = d8.authorize_transmit("bssid", BSSID, module="deauth")[0]
    granted = any(r.get("event") == "transmit.authorized" and
                  r.get("value") == BSSID
                  for r in d8.h_engagement_log({}).get("log", []))
    c("an out-of-scope BSSID or client is refused; an in-scope BSSID grants "
      "and is logged",
      "out of scope" in (out or "") and "out of scope" in (out_client or "") and
      ok_in and granted, (out, out_client, ok_in, granted))

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
