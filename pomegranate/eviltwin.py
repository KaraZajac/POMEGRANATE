# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The enterprise evil twin — an 802.1X/EAP twin that tests certificate trust.

Enterprise Wi-Fi authenticates over EAP (commonly PEAP-MSCHAPv2) against a
server, not a pre-shared key. This module impersonates such a network: it stands
the target SSID with its own EAP server, and a client that does not validate the
server certificate completes MSCHAPv2 against it and leaks a crackable
challenge/response plus its identity — while a client that validates the
certificate refuses and leaks nothing. So a capture *is* the finding that the
client's certificate validation is off.

It **transmits** (it beacons the impersonated SSID), so `start` is scope-gated at
the core like the rogue AP: the SSID must be authorized before any radio work.
The credential engine — the EAP/MSCHAPv2 parsing and the crackable NetNTLMv1
output — is `eap.py`, pure and RFC-2759-checked; this module wires it to the
radio and splits a capture by trust (the crackable material to an on-disk
evidence file; the identity, a hash and the finding to the engagement log and
the API). The EAP server **engine** is now complete — `eap.EapServer` drives the full
MSCHAPv2 exchange (built on the parser/builders in `eap.py`) and captures the
credential — so what remains is the on-air 802.1X/EAP transport (EAPOL via an
authenticator the image does not carry, hostapd; `wpa_supplicant`'s AP mode cannot
be one); `start` reports that honestly for now.
"""
import os
import time

from . import eap, radio
from .module import Module, ModuleError, audit_wifi, register


@register
class EvilTwin(Module):
    NAME = "eviltwin"
    SIDE = "red"
    INTERFACES = ("audit",)
    TRANSMITS = True

    def __init__(self, core):
        super().__init__(core)
        self._ssid = None
        self._channel = 1
        self._eap = "peap-mschapv2"
        self._server = None
        self._iface = None
        self._running = False
        self._started = None
        self._error = None
        self._captures = []

    # --- lifecycle -----------------------------------------------------

    def configure(self, ssid=None, channel=None, eap=None):
        if self._running:
            raise ModuleError("eviltwin: configure it before starting it")
        if ssid is not None:
            self._ssid = str(ssid)
        if channel is not None:
            self._channel = int(channel)
        if eap is not None:
            e = str(eap).lower()
            if e not in ("peap-mschapv2", "ttls-mschapv2"):
                raise ModuleError("eviltwin: eap must be peap-mschapv2 or "
                                  "ttls-mschapv2")
            self._eap = e

    def start(self):
        if self._running:
            return
        if not self._ssid:
            raise ModuleError("eviltwin: set an ssid first (configure ssid=...)")
        # the scope gate, at the core and before any radio work: the SSID this
        # twin would impersonate must be authorized (it transmits). A refused
        # SSID never reaches the air — exactly as for the rogue AP.
        ok, why = self.core.authorize_transmit("ssid", self._ssid,
                                                module=self.NAME)
        if not ok:
            self._error = why
            raise ModuleError(f"eviltwin: refused — {why}")
        # Standing the 802.1X/EAP server needs an authenticator the image does
        # not carry; the credential engine (eap.py) is ready and tested. Report
        # that honestly rather than stand a half-working AP.
        present = radio.enterprise_ap_available()
        self._error = "no 802.1X/EAP transport"
        raise ModuleError(
            "eviltwin: the enterprise evil twin's EAP server engine is ready "
            "(eap.EapServer drives the full MSCHAPv2 exchange and captures the "
            "credential), but it needs an 802.1X/EAP transport on the air — "
            + ("hostapd is present; wiring EAPOL to the server is pending"
               if present else
               "no authenticator (hostapd) is in this image, and "
               "wpa_supplicant's AP mode cannot be one") + ".")

    def stop(self):
        if self._running:
            self.core.log_event(event="eviltwin.stop", ssid=self._ssid)
        self._running = False
        self._server = None
        self._iface = None

    def running(self):
        return self._running

    # --- the capture pipeline (fed by the EAP server once it is up) -----

    def begin_capture(self, auth_challenge, essid=None):
        """open an EAP **server** session with the server's own
        AuthenticatorChallenge — what `start` will drive once the 802.1X/EAP
        transport stands up."""
        self._server = eap.EapServer(auth_challenge, essid or self._ssid)

    def server_hello(self):
        """the first frame the server sends (EAP-Request/Identity), or None"""
        return self._server.start() if self._server else None

    def drive(self, eap_bytes):
        """run one step of the server exchange on a received EAP frame: return
        ``(next_frame_or_None, public_capture_or_None)``, recording a capture
        (split by trust) if a credential falls out."""
        if self._server is None:
            return None, None
        reply, cap = self._server.feed(eap_bytes)
        return reply, (self._record(cap) if cap else None)

    def ingest(self, eap_bytes):
        """feed one EAP frame and return the public capture record, if any — a thin
        wrapper over `drive` for callers that only want the capture."""
        return self.drive(eap_bytes)[1]

    def _record(self, rec):
        """the crackable line to the on-disk evidence file; the identity, a hash
        and the finding (certificate not validated) to the log and the API."""
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        capdir = os.path.join(self.core.state_dir, "captures")
        try:
            os.makedirs(capdir, exist_ok=True)
            with open(os.path.join(capdir, "eviltwin.jtr"), "a") as f:
                f.write(rec["jtr"] + "\n")
        except OSError:
            pass
        pub = {"ts": ts, "username": rec["username"], "essid": rec["essid"],
               "hash": rec["hash"], "validated_cert": rec["validated_cert"]}
        self._captures.append(pub)
        self.core.log_event(event="eviltwin.capture", username=rec["username"],
                            essid=rec["essid"], hash=rec["hash"],
                            validated_cert=rec["validated_cert"])
        return pub

    # --- reporting -----------------------------------------------------

    def captures(self):
        return list(self._captures)

    def status(self):
        capfile = os.path.join(self.core.state_dir, "captures", "eviltwin.jtr")
        return {"ssid": self._ssid, "channel": self._channel, "eap": self._eap,
                "iface": self._iface, "running": self._running,
                "captures": len(self._captures),
                "file": capfile if self._captures else None,
                "error": self._error}
