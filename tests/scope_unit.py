#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the scope and engagement logic (no emulator).

    tests/scope_unit.py

Covers the matching primitives, the fail-closed / deny-wins decision, and the
engagement store (open, persist, can_transmit, close). Standard library only;
runs in well under a second.
"""
import datetime
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import engagement as eng          # noqa: E402
from pomegranate import engagementlog              # noqa: E402
from pomegranate.scope import Scope, match         # noqa: E402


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

    # matching primitives
    c("ssid exact and fnmatch pattern",
      match("ssid", "Corp", "Corp") and match("ssid", "Corp-Guest", "Corp-*")
      and not match("ssid", "Other", "Corp-*"))
    c("bssid full MAC and OUI prefix",
      match("bssid", "02:aa:bb:cc:dd:ee", "02:aa:bb:cc:dd:ee")
      and match("bssid", "02:aa:bb:11:22:33", "02:aa:bb")
      and not match("bssid", "02:ab:bb:11:22:33", "02:aa:bb"))
    c("net CIDR and vlan",
      match("net", "10.1.2.3", "10.0.0.0/8")
      and not match("net", "192.168.1.1", "10.0.0.0/8")
      and match("net", "vlan:100", "vlan:100"))
    c("channel number and band",
      match("channel", "36", "36") and match("channel", "5:36", "band:5")
      and not match("channel", "2.4:6", "band:5"))

    # the decision: deny wins, allow fails closed
    s = Scope()
    c("empty allow -> out (fail-closed)", s.decide("ssid", "Corp")[0] is False)
    s.add("allow", "ssid", "Corp-*")
    c("allow match -> in", s.decide("ssid", "Corp-Guest")[0] is True)
    c("no allow match -> out", s.decide("ssid", "Home")[0] is False)
    s.add("allow", "bssid", "02:aa:bb")
    s.add("deny", "bssid", "02:aa:bb:cc:dd:ee")
    deny = s.decide("bssid", "02:aa:bb:cc:dd:ee")
    c("deny wins over an allowing OUI",
      deny[0] is False and "denied" in deny[1], str(deny))
    c("an allowed OUI that is not denied -> in",
      s.decide("bssid", "02:aa:bb:11:22:33")[0] is True)
    c("a bad kind -> out", s.decide("bogus", "x")[0] is False)

    # a malformed MAC entry fails loud at add() instead of silently widening:
    # _octets would strip the non-hex 'gg' and leave a shorter, broader prefix
    def _raises(fn):
        try:
            fn()
            return False
        except ValueError:
            return True
    c("a non-hex / wrong-length bssid|client entry is rejected",
      _raises(lambda: Scope().add("allow", "bssid", "02:gg:bb"))
      and _raises(lambda: Scope().add("deny", "client", "02:aa:b"))
      and _raises(lambda: Scope().add("allow", "bssid", "02:aa:bb:cc:dd:ee:ff")))
    oks = Scope()
    oks.add("allow", "bssid", "02:aa:bb")               # OUI prefix
    oks.add("allow", "client", "0011.2233.4455")        # dotted full MAC
    c("a valid MAC / OUI entry is still accepted",
      oks.allow["bssid"] == ["02:aa:bb"]
      and oks.allow["client"] == ["0011.2233.4455"])

    # the engagement store
    with tempfile.TemporaryDirectory() as d:
        st = eng.Store(d)
        c("no active engagement at first", st.active() is None)
        e = st.open("Acme Audit", operator="kara", client="Acme",
                    authorization="SOW-7")
        a = st.active()
        c("open -> active, fields persisted",
          a is not None and a.name == "Acme Audit"
          and a.authorization == "SOW-7")
        ok, why = e.can_transmit()
        c("can_transmit: no (empty allow-scope)",
          ok is False and "allow-scope" in why, why)
        e.scope.add("allow", "ssid", "Corp-*")
        e.save()
        ok, why = st.active().can_transmit()
        c("can_transmit: yes (authorization + non-empty allow)", ok is True,
          why)

        past = (datetime.datetime.now(datetime.timezone.utc)
                - datetime.timedelta(hours=1)).isoformat()
        e2 = st.open("Past", authorization="SOW-8", ends=past)
        e2.scope.add("allow", "ssid", "*")
        e2.save()
        ok, why = st.active().can_transmit()
        c("can_transmit: no (end time passed)",
          ok is False and "end time" in why, why)

        e3 = st.open("NoAuthz")
        e3.scope.add("allow", "ssid", "*")
        e3.save()
        c("can_transmit: no (no authorization)",
          st.active().can_transmit()[0] is False)

        rows = engagementlog.read(st.active().log_path)
        c("log recorded the opening",
          any(r.get("event") == "engagement.opened" for r in rows))
        st.close()
        c("close clears the active engagement", st.active() is None)

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
