# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Recon: the monitor-mode survey, and the live picture it keeps.

Recon owns the audit radio in monitor mode, hops it across the channels, and
feeds every frame it hears (parsed by dot11.py, captured by sniff.py) into a
live picture: an access-point table and a station table. It transmits nothing,
and it is what red chooses targets from and blue reasons over, and what the UIs
show. This is POMEGRANATE's first module (the lifecycle in module.py).

The picture is the testable heart and is kept separate from the radio and the
thread: `Picture.update(frame)` is pure, so the table logic is unit-tested
without a radio.
"""
import threading
import time

from . import radio, sniff
from .module import Module, ModuleError, audit_wifi, register

BROADCAST = "ff:ff:ff:ff:ff:ff"

# a sane default sweep: the 2.4 GHz primaries and the common 5 GHz channels. The
# radio and regdomain decide which are usable; ones that will not tune are
# skipped. 6 GHz is off by default (hardware-dependent) and can be configured in.
DEFAULT_CHANNELS = (1, 6, 11, 36, 40, 44, 48, 149, 153, 157, 161)
DEFAULT_DWELL = 0.35            # seconds per channel
DEAUTH_WINDOW = 10.0           # seconds of deauth/disassoc history kept per BSS
_DEAUTH_CAP = 2048             # hard cap on events kept per BSS (a memory bound)


# --- the live picture (pure) ---------------------------------------------

class Picture:
    """the access-point and station tables, built from parsed frames"""

    def __init__(self):
        self.aps = {}           # bssid -> record
        self.stations = {}      # mac -> record
        self.deauths = {}       # bssid -> [(ts, target, src, kind)] in-window

    def update(self, f, now=None):
        if not f.ok:
            return
        now = int(now if now is not None else time.time())
        if f.name in ("beacon", "probe-resp") and f.bssid and \
                f.bssid != BROADCAST:
            self._ap(f, now)
            return
        if f.name in ("deauth", "disassoc") and f.bssid and \
                f.bssid != BROADCAST:
            self._deauth(f, now)
            return
        ta = f.transmitter
        if not ta or ta == BROADCAST or ta == f.bssid:
            return              # broadcast, or the frame's own AP: not a station
        self._station(f, now, ta)

    def _ap(self, f, now):
        ap = self.aps.get(f.bssid)
        if ap is None:
            ap = self.aps[f.bssid] = {
                "bssid": f.bssid, "ssid": None, "channel": None, "band": None,
                "security": None, "suite": None, "akms": [], "mfp": None,
                "transition": False, "signal": None, "beacons": 0,
                "first_seen": now, "last_seen": now}
        if f.ssid:
            ap["ssid"] = f.ssid
        if f.channel is not None:
            ap["channel"] = f.channel
        if f.band:
            ap["band"] = f.band
        if f.security:
            ap["security"] = f.security
        if f.rsn and f.rsn.get("present"):      # the detailed RSN / AKM picture
            ap["suite"] = f.rsn["suite"]
            ap["akms"] = f.rsn["akm_names"]
            ap["mfp"] = ("required" if f.rsn["mfp_required"] else
                         "capable" if f.rsn["mfp_capable"] else "none")
            ap["transition"] = f.rsn["transition"]
        if f.signal is not None:
            ap["signal"] = f.signal
        if f.name == "beacon":
            ap["beacons"] += 1
        ap["last_seen"] = now

    def _station(self, f, now, ta):
        st = self.stations.get(ta)
        if st is None:
            st = self.stations[ta] = {
                "mac": ta, "name": None, "kind": None, "associated": None,
                "probes": [], "signal": None, "frames": 0,
                "first_seen": now, "last_seen": now}
        st["frames"] += 1
        if f.signal is not None:
            st["signal"] = f.signal
        if f.dev_name:
            st["name"] = f.dev_name
        if f.dev_type:
            st["kind"] = list(f.dev_type)
        if f.name == "probe-req" and f.ssid and f.ssid not in st["probes"]:
            st["probes"].append(f.ssid)
        if f.bssid and f.bssid != BROADCAST:        # it is talking to this BSS
            st["associated"] = f.bssid
        st["last_seen"] = now

    def _deauth(self, f, now):
        """record a deauth/disassoc frame against its BSS, keeping only the
        recent window (so a flood that stops ages out). target = the receiver
        (broadcast for a whole-BSS flood, or one client); src = the sender."""
        evs = self.deauths.setdefault(f.bssid, [])
        evs.append((now, f.receiver, f.transmitter, f.name))
        cut = now - DEAUTH_WINDOW
        if evs[0][0] < cut:
            evs[:] = [e for e in evs if e[0] >= cut]
        if len(evs) > _DEAUTH_CAP:
            del evs[:len(evs) - _DEAUTH_CAP]

    def _deauth_table(self, now):
        """per-BSS deauth/disassoc summaries within the window, heaviest first —
        what the blue detector reasons over."""
        cut = now - DEAUTH_WINDOW
        out = []
        for bssid, evs in self.deauths.items():
            recent = [e for e in evs if e[0] >= cut]
            if not recent:
                continue
            targets = sorted({e[1] for e in recent})
            out.append({
                "bssid": bssid, "count": len(recent), "window": DEAUTH_WINDOW,
                "first_seen": recent[0][0], "last_seen": recent[-1][0],
                "broadcast": any(t == BROADCAST for t in targets),
                "targets": [t for t in targets if t != BROADCAST],
                "sources": sorted({e[2] for e in recent}),
                "kinds": sorted({e[3] for e in recent})})
        return sorted(out, key=lambda d: (-d["count"], d["bssid"]))

    def snapshot(self, now=None):
        now = int(now if now is not None else time.time())
        return {"access_points": sorted(self.aps.values(),
                                        key=lambda a: a["bssid"]),
                "stations": sorted(self.stations.values(),
                                   key=lambda s: s["mac"]),
                "deauths": self._deauth_table(now)}


# --- the module ----------------------------------------------------------

@register
class Recon(Module):
    NAME = "recon"
    SIDE = "both"
    INTERFACES = ("audit",)
    TRANSMITS = False

    def __init__(self, core):
        super().__init__(core)
        self._picture = Picture()
        self._lock = threading.Lock()
        self._thread = None
        self._stop = threading.Event()
        self._mon = None
        self._channels = list(DEFAULT_CHANNELS)
        self._dwell = DEFAULT_DWELL
        self._audit = None
        self._channel = None
        self._sweeps = 0
        self._error = None

    def configure(self, channels=None, dwell=None):
        if self.running():
            raise ModuleError("recon: configure it before starting it")
        if channels is not None:
            chans = [int(c) for c in channels]
            if not chans:
                raise ModuleError("recon: the channel list is empty")
            self._channels = chans
        if dwell is not None:
            d = float(dwell)
            if d <= 0:
                raise ModuleError("recon: dwell must be positive")
            self._dwell = d

    def start(self):
        if self.running():
            return
        if not radio.available():
            raise ModuleError("recon: iw/ip not found (cannot drive the radio)")
        audit = self._audit_iface()
        if not audit:
            raise ModuleError("recon: no audit radio — give a Wi-Fi interface "
                              "the audit role first")
        try:
            self._mon = radio.monitor_up(audit)
        except OSError as e:
            raise ModuleError(f"recon: {e}")
        self._audit, self._error = audit, None
        self._picture = Picture()
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        t = self._thread
        if t is not None:
            t.join(timeout=self._dwell * 2 + 2)
        self._thread = None
        if self._mon is not None:
            radio.monitor_down(self._mon)
            self._mon = None
        if self._audit:
            radio.link_up(self._audit)      # hand the radio back up

    def running(self):
        return self._thread is not None and self._thread.is_alive()

    def status(self):
        with self._lock:
            n_ap, n_st = len(self._picture.aps), len(self._picture.stations)
        return {"scanning": self.running(), "audit": self._audit,
                "monitor": self._mon, "channel": self._channel,
                "channels": list(self._channels), "dwell": self._dwell,
                "sweeps": self._sweeps, "access_points": n_ap,
                "stations": n_st, "error": self._error}

    def picture(self):
        with self._lock:
            return self._picture.snapshot()

    # --- internals -----------------------------------------------------

    def _audit_iface(self):
        return audit_wifi(self.core.state_dir)

    def _run(self):
        try:
            sock = sniff.open_monitor(self._mon)
        except OSError as e:
            self._error = str(e)
            return
        try:
            while not self._stop.is_set():
                swept = False
                for ch in self._channels:
                    if self._stop.is_set():
                        break
                    if not radio.set_channel(self._mon, ch):
                        continue                # not a usable channel here
                    self._channel = ch
                    swept = True
                    for f in sniff.frames(sock, seconds=self._dwell,
                                          stop=self._stop.is_set):
                        with self._lock:
                            self._picture.update(f)
                if swept:
                    self._sweeps += 1
                elif not self._stop.is_set():
                    time.sleep(0.2)             # no channel tuned; do not spin
        finally:
            sock.close()
            self._channel = None
