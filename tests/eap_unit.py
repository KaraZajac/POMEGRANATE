#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the EAP / MSCHAPv2 engine (no emulator).

    tests/eap_unit.py

Checks the enterprise evil twin's credential engine against RFC 2759's own test
vector (§9.2): the MSCHAPv2 challenge hash, the crackable NetNTLMv1 lines (John
`$NETNTLM$` and hashcat ``-m 5500``), the EAP frame parser (identity and the
MSCHAPv2 response), the collector (a response -> a capture, the finding that the
certificate was not validated, de-dup), and the eviltwin module's capture split
by trust — the crackable line to the on-disk evidence file; only the identity, a
hash and the finding to the log and the API. Pure, standard library, under a
second.
"""
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import eap, eviltwin                   # noqa: E402

# RFC 2759 §9.2 test vectors
USER = "User"
AUTH = bytes.fromhex("5B5D7C7D7B3F2F3E3C2C602132262628")     # AuthenticatorChal
PEER = bytes.fromhex("21402324255E262A28295F2B3A337C7E")     # PeerChallenge
CHAL = bytes.fromhex("D02E4386BCE91226")                     # ChallengeHash
NTRESP = bytes.fromhex("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF")


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


class FakeCore:
    """the slice of the Daemon a module touches: a state dir and the log"""

    def __init__(self, state_dir):
        self.state_dir = state_dir
        self.events = []

    def log_event(self, **fields):
        self.events.append(fields)


def main():
    c = Checks()

    # 1. the MSCHAPv2 challenge hash matches RFC 2759 §9.2
    got = eap.challenge_hash(PEER, AUTH, USER)
    c("the MSCHAPv2 challenge hash matches the RFC 2759 vector", got == CHAL,
      got.hex())

    # 2. the crackable NetNTLMv1 lines
    jtr = eap.netntlm_jtr(USER, CHAL, NTRESP)
    hc = eap.hashcat_5500(USER, CHAL, NTRESP)
    c("the John ($NETNTLM$) and hashcat -m 5500 lines are well-formed",
      jtr == f"User:$NETNTLM${CHAL.hex()}${NTRESP.hex()}" and
      hc == f"User::::{NTRESP.hex()}:{CHAL.hex()}", (jtr, hc))

    # 3. an EAP-Response/Identity parses
    pi = eap.parse_eap(eap.build_eap_identity("User@corp"))
    c("an EAP identity parses", pi and pi["type"] == eap.EAP_IDENTITY and
      pi["identity"] == "User@corp", pi)

    # 4. an EAP-MSCHAPv2 response parses: peer challenge, NT response, name
    r = eap.parse_eap(eap.build_mschap_response(PEER, NTRESP, USER))
    c("an MSCHAPv2 response parses: the peer challenge, the NT response, name",
      r and r["type"] == eap.EAP_MSCHAPV2 and r["opcode"] == eap.MS_RESPONSE and
      r["peer_challenge"] == PEER and r["nt_response"] == NTRESP and
      r["name"] == USER, r)

    # 5. a short / garbage / wrong-code frame -> None, never an exception
    c("a short or non-EAP frame is rejected (None), never an exception",
      eap.parse_eap(b"\x02\x01") is None and eap.parse_eap(b"") is None and
      eap.parse_eap(b"\x09\x01\x00\x05\x01") is None)    # EAP code 9 is invalid

    # 6. the collector: a response -> a capture with the RFC challenge + finding
    col = eap.EapCollector(AUTH, "CorpWiFi")
    col.feed(eap.build_eap_identity(USER))
    rec = col.feed(eap.build_mschap_response(PEER, NTRESP, USER))
    c("the collector captures a credential: the RFC challenge, the NT response, "
      "and the finding that the certificate was not validated",
      rec and rec["username"] == USER and rec["challenge"] == CHAL.hex() and
      rec["nt_response"] == NTRESP.hex() and rec["validated_cert"] is False and
      rec["jtr"] == jtr and len(col.captures) == 1, rec)

    # 7. de-dup by content hash
    col.feed(eap.build_mschap_response(PEER, NTRESP, USER))
    c("captures de-duplicate by content hash", len(col.captures) == 1,
      len(col.captures))

    # 8. a Request / non-Response frame yields no capture
    c("a Request (not Response) frame yields no capture, no new entry",
      col.feed(eap.build_mschap_challenge(AUTH, USER)) is None and
      len(col.captures) == 1)

    # 9. the module declares what it is
    d = eviltwin.EvilTwin(FakeCore("/tmp")).describe()
    c("eviltwin declares: red, needs an audit radio, transmits",
      d["side"] == "red" and d["interfaces"] == ["audit"] and
      d["transmits"] is True and d["running"] is False, d)

    # 10. the module's capture split by trust
    with tempfile.TemporaryDirectory() as td:
        core = FakeCore(td)
        et = eviltwin.EvilTwin(core)
        et.configure(ssid="CorpWiFi")
        et.begin_capture(AUTH)
        et.ingest(eap.build_mschap_response(PEER, NTRESP, USER))
        disk = (pathlib.Path(td) / "captures" / "eviltwin.jtr").read_text()
        ev = [e for e in core.events if e.get("event") == "eviltwin.capture"]
        caps = et.captures()
        c("ingest splits by trust: the crackable line to the evidence file; "
          "only the identity, a hash and the finding to the log and the API",
          NTRESP.hex() in disk and jtr in disk and len(caps) == 1 and
          caps[0]["username"] == USER and caps[0]["validated_cert"] is False and
          "nt_response" not in caps[0] and "jtr" not in caps[0] and
          len(ev) == 1 and ev[0]["username"] == USER and
          ev[0]["hash"] == rec["hash"], (caps, ev))

    # 11. configure validation
    et = eviltwin.EvilTwin(FakeCore("/tmp"))
    try:
        et.configure(eap="bogus")
        bad = False
    except eviltwin.ModuleError:
        bad = True
    et.configure(ssid="X", channel=6, eap="ttls-mschapv2")
    c("configure rejects an unknown EAP method and takes the known ones",
      bad and et._eap == "ttls-mschapv2" and et._ssid == "X" and
      et._channel == 6, (bad, et._eap))

    # 12. the EAP server state machine drives the whole exchange
    srv = eap.EapServer(AUTH, "CorpWiFi")
    hello = eap.parse_eap(srv.start())
    chal_frame, cap0 = srv.feed(eap.build_eap_identity(USER,
                                                       code=eap.EAP_RESPONSE))
    chal = eap.parse_eap(chal_frame)
    succ_frame, cap = srv.feed(eap.build_mschap_response(PEER, NTRESP, USER))
    succ = eap.parse_eap(succ_frame)
    c("EapServer drives Request/Identity -> MSCHAPv2 Challenge -> capture + Success",
      hello["code"] == eap.EAP_REQUEST and hello["type"] == eap.EAP_IDENTITY
      and cap0 is None and chal["opcode"] == eap.MS_CHALLENGE
      and chal["auth_challenge"] == AUTH
      and cap and cap["username"] == USER and cap["challenge"] == CHAL.hex()
      and succ["code"] == eap.EAP_SUCCESS and srv.state == "done",
      (hello, chal, cap and cap["challenge"]))

    # 13. eviltwin drives that server end to end, recording the split capture
    with tempfile.TemporaryDirectory() as td:
        et = eviltwin.EvilTwin(FakeCore(td))
        et.configure(ssid="CorpWiFi")
        et.begin_capture(AUTH)
        hello2 = eap.parse_eap(et.server_hello())
        reply1, pub1 = et.drive(eap.build_eap_identity(USER,
                                                       code=eap.EAP_RESPONSE))
        reply2, pub2 = et.drive(eap.build_mschap_response(PEER, NTRESP, USER))
        c("eviltwin drives the EAP server: hello -> challenge -> captured credential",
          hello2["type"] == eap.EAP_IDENTITY and pub1 is None
          and eap.parse_eap(reply1)["opcode"] == eap.MS_CHALLENGE
          and pub2 and pub2["username"] == USER
          and eap.parse_eap(reply2)["code"] == eap.EAP_SUCCESS
          and "nt_response" not in pub2, (pub2,))

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
