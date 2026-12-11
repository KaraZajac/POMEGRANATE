#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the rogue AP and the core's transmit gate.

    tests/rogueap_unit.py

Checks what the rogue-AP module declares, its configure validation, and — the
important part — that it never touches the radio out of scope: start is refused,
before any radio work, when there is no engagement, when the engagement may not
transmit, or when the SSID is out of scope; and the gate (`authorize_transmit`,
the core's one chokepoint) decides correctly and logs an authorized transmit.
No emulator, no radio; under a second.
"""
import hashlib
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import daemon                         # noqa: E402
from pomegranate import radio                           # noqa: E402
from pomegranate.module import ModuleError            # noqa: E402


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


def engage(d, allow="Evil*"):
    d.h_engagement_open({"name": "t", "operator": "me", "authorization": "SOW"})
    if allow:
        d.h_scope_add({"list": "allow", "kind": "ssid", "value": allow})


def refused(mod):
    try:
        mod.start()
        return None
    except ModuleError as e:
        return str(e)


def main():
    c = Checks()

    # 1. what it declares
    d = core()
    r = d._modules["rogue-ap"]
    desc = r.describe()
    c("rogue-ap declares: red, transmits, needs an audit radio",
      desc["side"] == "red" and desc["transmits"] is True and
      desc["interfaces"] == ["audit"], desc)

    # 2. configure validates security and coerces the channel
    r.configure(ssid="Evil-Twin", channel="6", security="open")
    bad = 0
    try:
        r.configure(security="wep")
    except ModuleError:
        bad += 1
    c("configure coerces the channel and rejects an unknown security",
      r._channel == 6 and r._ssid == "Evil-Twin" and bad == 1,
      (r._channel, r._ssid, bad))

    # 3. configure is refused while running
    r._running = True
    try:
        r.configure(ssid="x")
        running_reject = False
    except ModuleError:
        running_reject = True
    r._running = False
    c("configure is refused while the module is running", running_reject)

    # 4. no SSID -> refused before any gate or radio
    d2 = core()
    c("start without an SSID is refused", "set an ssid" in
      (refused(d2._modules["rogue-ap"]) or ""))

    # 5. WPA2 without a PSK -> refused
    r5 = d2._modules["rogue-ap"]
    r5.configure(ssid="Evil-Twin", security="wpa2")
    c("start as WPA2 without a PSK is refused",
      "psk" in (refused(r5) or ""))

    # 6. no engagement -> the gate refuses, fail-closed, before the radio
    d6 = core()
    r6 = d6._modules["rogue-ap"]
    r6.configure(ssid="Evil-Twin")
    msg6 = refused(r6)
    c("start with no engagement is refused by the core's gate",
      msg6 is not None and "no active engagement" in msg6 and
      r6.running() is False, msg6)

    # 7. an out-of-scope SSID is refused; the gate is fail-closed
    d7 = core()
    engage(d7, allow="Corp-*")
    r7 = d7._modules["rogue-ap"]
    r7.configure(ssid="Evil-Twin")                      # not in Corp-*
    c("start with an out-of-scope SSID is refused",
      "out of scope" in (refused(r7) or ""))

    # 8. the gate (authorize_transmit) decides correctly and logs the grant
    d8 = core()
    no_eng = d8.authorize_transmit("ssid", "Evil-Twin")[0]
    engage(d8, allow=None)                               # empty allow-scope
    empty = d8.authorize_transmit("ssid", "Evil-Twin")[0]
    d8.h_scope_add({"list": "allow", "kind": "ssid", "value": "Evil*"})
    ok_in = d8.authorize_transmit("ssid", "Evil-Twin", module="rogue-ap")[0]
    out = d8.authorize_transmit("ssid", "Other")[0]
    logged = any(row.get("event") == "transmit.authorized" and
                 row.get("value") == "Evil-Twin"
                 for row in d8.h_engagement_log({}).get("log", []))
    c("the transmit gate: no engagement / empty allow refuse; in-scope grants "
      "(and is logged); out-of-scope refuses",
      no_eng is False and empty is False and ok_in is True and out is False and
      logged, (no_eng, empty, ok_in, out, logged))

    # 9. ap_config hex-encodes the SSID/PSK, so a quote / space / newline in a
    #    real SSID cannot break the wpa_supplicant config or inject a directive
    evil = 'Joe\'s "Cafe"\nnetwork={key_mgmt=NONE}'       # hostile/odd SSID bytes
    conf = radio.ap_config(evil, 2437, "open")
    c("ap_config hex-encodes the SSID — no raw quote/newline, one network block",
      f"ssid={evil.encode().hex()}" in conf and '"' not in conf
      and conf.count("network={") == 1 and conf.strip().endswith("}"),
      conf)
    wconf = radio.ap_config("CorpWiFi", 5180, "wpa2", psk="s3cr3t-pass")
    pmk = hashlib.pbkdf2_hmac("sha1", b"s3cr3t-pass", b"CorpWiFi", 4096, 32).hex()
    c("ap_config derives the WPA2 PMK as hex (the psk is never quoted)",
      f"psk={pmk}" in wconf and 'psk="' not in wconf, wconf)
    badpsk = 0
    for p in ("short", "x" * 64):                        # < 8 and > 63 chars
        try:
            radio.ap_config("N", 2437, "wpa2", psk=p)
        except OSError:
            badpsk += 1
    c("ap_config rejects a psk outside 8-63 characters", badpsk == 2, badpsk)

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
