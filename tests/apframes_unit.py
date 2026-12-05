#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host checks for the software-AP frame builders (no emulator).

    tests/apframes_unit.py

apframes.py builds the frames the enterprise evil twin injects to stand a
WPA2-Enterprise AP in software. These checks round-trip each through the
`dot11` parser (and the `capture` / `eap` path for the EAPOL one): a beacon and
probe response advertise the SSID, channel and WPA2-Enterprise RSN; the
authentication and association responses parse; and an EAP packet wrapped in an
EAPOL data frame comes back out intact. Pure, standard library only.
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import apframes, capture, dot11, eap   # noqa: E402

RT = b"\x00\x00\x08\x00\x00\x00\x00\x00"                # the injection radiotap
BSSID = "02:00:00:00:00:aa"
STA = "06:4f:4d:00:00:01"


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

    # 1. the beacon: SSID, channel, and a WPA2-Enterprise RSN
    b = dot11.parse(RT + apframes.beacon(BSSID, "CorpWiFi", 6))
    c("the beacon parses as WPA2-Enterprise with its SSID and channel",
      b.ok and b.name == "beacon" and b.ssid == "CorpWiFi" and b.channel == 6
      and b.bssid == BSSID and b.security == "wpa2"
      and b.rsn and b.rsn.get("suite") == "wpa2-enterprise",
      f"ok={b.ok} name={b.name} ssid={b.ssid} ch={b.channel} rsn={b.rsn}")

    # 2. the probe response: the same, addressed to the station
    p = dot11.parse(RT + apframes.probe_resp(BSSID, STA, "CorpWiFi", 6))
    c("the probe response parses, addressed to the client",
      p.ok and p.name == "probe-resp" and p.ssid == "CorpWiFi"
      and p.rsn and p.rsn.get("suite") == "wpa2-enterprise"
      and p.addr1 == STA, f"ok={p.ok} name={p.name} a1={p.addr1}")

    # 3. the authentication response (open system)
    a = dot11.parse(RT + apframes.auth_resp(BSSID, STA))
    c("the authentication response parses", a.ok and a.name == "auth"
      and a.addr1 == STA, f"ok={a.ok} name={a.name}")

    # 4. the association response
    ar = dot11.parse(RT + apframes.assoc_resp(BSSID, STA))
    c("the association response parses",
      ar.ok and ar.name == "assoc-resp" and ar.addr1 == STA,
      f"ok={ar.ok} name={ar.name}")

    # 5. an EAP packet wrapped in an EAPOL data frame round-trips out
    challenge = eap.build_mschap_challenge(b"A" * 16, name="CorpWiFi", eap_id=7)
    frame = apframes.data_eapol(BSSID, STA, apframes.eapol(challenge))
    f = dot11.parse(RT + frame)
    payload = capture.eapol_payload(f)
    got = apframes.eap_of_eapol(payload) if payload else None
    c("an EAP packet rides out in an EAPOL data frame and comes back intact",
      f.ok and payload is not None and got == challenge,
      f"ok={f.ok} payload={'y' if payload else 'n'} match={got == challenge}")

    # 6. and the recovered EAP packet parses back as the MSCHAPv2 Challenge
    pe = eap.parse_eap(got) if got else None
    c("the recovered EAP packet parses as an MSCHAPv2 Challenge",
      pe and pe.get("code") == eap.EAP_REQUEST
      and pe.get("auth_challenge") == b"A" * 16, f"parsed={pe}")

    # 7. the EAPOL parser rejects a non-EAP (EAPOL-Key) payload
    c("eap_of_eapol returns None for a non-EAP EAPOL payload",
      apframes.eap_of_eapol(bytes([1, 3, 0, 95])) is None
      and apframes.eap_of_eapol(b"") is None)

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed, 7 checks")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
