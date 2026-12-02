# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The rogue access point — POMEGRANATE's first red module.

It raises an access point on the audit radio, impersonating a network so clients
associate to it; a man-in-the-middle flow then runs behind it (the firewall's
CLIENTS zone and the uplink NAT carry the clients out, docs/ARCHITECTURE.md). It
answers broadcast probes as any AP does; directed-probe (Karma/MANA) answering
for arbitrary names is a later refinement, and de-prioritised — modern clients
probe with no name and random MACs (see the threat note in the README).

It **transmits**, so it is scope-gated at the core: start refuses unless the
engagement may transmit and the SSID is in scope. The gate is the core's
(`Daemon.authorize_transmit`), not this module's — one chokepoint decides what
may be touched, so a bug here cannot put a transmission out of scope. The native
path is wpa_supplicant's AP mode (radio.py); hostapd is not in the image.
"""
import time

from . import radio
from .module import Module, ModuleError, audit_wifi, register


@register
class RogueAP(Module):
    NAME = "rogue-ap"
    SIDE = "red"
    INTERFACES = ("audit",)
    TRANSMITS = True

    def __init__(self, core):
        super().__init__(core)
        self._ssid = None
        self._channel = 6
        self._security = "open"
        self._psk = None
        self._iface = None
        self._running = False
        self._started = None
        self._error = None

    def configure(self, ssid=None, channel=None, security=None, psk=None):
        if self._running:
            raise ModuleError("rogue-ap: configure it before starting it")
        if ssid is not None:
            self._ssid = str(ssid)
        if channel is not None:
            self._channel = int(channel)
        if security is not None:
            s = str(security).lower()
            if s not in ("open", "wpa2"):
                raise ModuleError("rogue-ap: security must be open or wpa2")
            self._security = s
        if psk is not None:
            self._psk = str(psk)

    def start(self):
        if self._running:
            return
        if not self._ssid:
            raise ModuleError("rogue-ap: set an ssid first "
                              "(configure ssid=...)")
        if self._security == "wpa2" and not self._psk:
            raise ModuleError("rogue-ap: wpa2 needs a psk (configure psk=...)")
        # the scope gate, at the core and before any radio work: a refused
        # transmission never touches the air.
        ok, why = self.core.authorize_transmit("ssid", self._ssid,
                                                module=self.NAME)
        if not ok:
            self._error = why
            raise ModuleError(f"rogue-ap: refused — {why}")
        if not radio.available():
            raise ModuleError("rogue-ap: iw/ip not found (cannot drive "
                              "the radio)")
        iface = audit_wifi(self.core.state_dir)
        if not iface:
            raise ModuleError("rogue-ap: no audit radio — give a Wi-Fi "
                              "interface the audit role first")
        try:
            radio.ap_up(iface, self._ssid, self._channel, self._security,
                        self._psk)
        except OSError as e:
            self._error = str(e)
            raise ModuleError(f"rogue-ap: {e}")
        self._iface, self._running, self._error = iface, True, None
        self._started = time.time()
        self.core.log_event(event="rogue-ap.start", ssid=self._ssid,
                            channel=self._channel, security=self._security,
                            iface=iface)

    def stop(self):
        if self._iface:
            radio.ap_down(self._iface)
        if self._running:
            self.core.log_event(event="rogue-ap.stop", ssid=self._ssid)
        self._running, self._iface = False, None

    def running(self):
        return self._running

    def status(self):
        clients = (radio.ap_stations(self._iface)
                   if self._running and self._iface else [])
        return {"ssid": self._ssid, "channel": self._channel,
                "security": self._security, "iface": self._iface,
                "running": self._running, "clients": clients,
                "error": self._error}
