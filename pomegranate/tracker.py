# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Signal tracker — walk a device down by its radio strength.

Pick one target (a BSSID or a client MAC) and this module sits on its channel and
watches how loud it is: every frame the target sends or receives carries the
receiver's RSSI in the radiotap header, and the trend of that number is a
direction. Rising (less negative) means you are getting closer; falling means
farther. It is the "hunt the rogue AP / find the device" view — passive, it
transmits nothing, and it is the same move whether you are red (locate a client)
or blue (locate a rogue AP).

The signal maths is pure and unit-tested: `involves` / `observe_signal` pick the
target's frames out of the stream, and the tracker's `_ingest` keeps the rolling
history, the smoothed value, the min/max and the warmer/colder trend. The monitor
socket and the reader thread only wrap them, exactly as in `capture` / `recon`.
"""
import threading
import time
from collections import deque

from . import dot11, radio, sniff
from .module import Module, ModuleError, audit_wifi, register

TRACKMON = "pomtrk0"              # the tracker's own monitor vif
_HISTORY = 120                   # samples kept for the live view
_ALPHA = 0.4                     # EWMA weight for the smoothed RSSI
_TREND_DB = 1.5                  # dB change that counts as closer / farther


def _norm(mac):
    return (mac or "").lower()


def involves(frame, target):
    """true if @target (a MAC) is any address of @frame — it sent it, received
    it, or it is the BSSID."""
    t = _norm(target)
    return t != "" and t in (_norm(frame.addr1), _norm(frame.addr2),
                             _norm(frame.addr3))


def observe_signal(frame, target):
    """the RSSI (dBm) of a parsed frame that involves @target and carries a
    signal, or None. Pure — the one place the stream is filtered to the target."""
    if not getattr(frame, "ok", False) or frame.signal is None:
        return None
    if not involves(frame, target):
        return None
    return int(frame.signal)


def strength_pct(rssi):
    """map an RSSI in dBm to a 0–100 strength (−90 → 0, −30 → 100), for a bar"""
    if rssi is None:
        return 0
    pct = (rssi + 90) / 60.0 * 100.0
    return int(max(0, min(100, round(pct))))


def trend_of(samples):
    """'closer' / 'farther' / 'steady' from recent RSSI @samples (oldest→newest),
    or '—' with too few. Compares the mean of the last few to the few before."""
    vals = [s for s in samples if s is not None]
    if len(vals) < 4:
        return "—"
    n = min(3, len(vals) // 2)
    recent = sum(vals[-n:]) / n
    prior = sum(vals[-2 * n:-n]) / n
    delta = recent - prior
    if delta >= _TREND_DB:
        return "closer"
    if delta <= -_TREND_DB:
        return "farther"
    return "steady"


@register
class Tracker(Module):
    NAME = "tracker"
    SIDE = "both"
    INTERFACES = ("audit",)
    TRANSMITS = False

    def __init__(self, core):
        super().__init__(core)
        self._target = None
        self._channel = None
        self._iface = None
        self._mon = None
        self._thread = None
        self._stop = threading.Event()
        self._error = None
        self._reset_stats()

    def _reset_stats(self):
        self._history = deque(maxlen=_HISTORY)
        self._samples = 0
        self._last = None
        self._smoothed = None
        self._min = None
        self._max = None
        self._last_seen = None

    # --- lifecycle -----------------------------------------------------

    def configure(self, target=None, channel=None):
        if self.running():
            raise ModuleError("tracker: configure it before starting it")
        if target is not None:
            mac = str(target).strip().lower()
            if not _valid_mac(mac):
                raise ModuleError(f"tracker: bad target MAC {target!r}")
            self._target = mac
        if channel is not None:
            try:
                self._channel = int(channel)
            except (TypeError, ValueError):
                raise ModuleError(f"tracker: bad channel {channel!r}")

    def _lookup_channel(self):
        """find the target's channel from recon's picture, when not given"""
        mods = getattr(self.core, "_modules", None)
        recon = mods.get("recon") if isinstance(mods, dict) else None
        if recon is None:
            return None
        try:
            pic = recon.picture()
        except Exception:                                # noqa: BLE001
            return None
        for ap in pic.get("access_points", []):
            if _norm(ap.get("bssid")) == self._target and ap.get("channel"):
                return int(ap["channel"])
        return None

    def start(self):
        if self.running():
            return
        if not self._target:
            raise ModuleError("tracker: no target — set one with "
                              "configure --target <MAC>")
        if not radio.available():
            raise ModuleError("tracker: iw/ip not found (cannot drive the radio)")
        iface = audit_wifi(self.core.state_dir)
        if not iface:
            raise ModuleError("tracker: no audit radio — give a Wi-Fi interface "
                              "the audit role first")
        channel = self._channel or self._lookup_channel()
        if not channel:
            raise ModuleError("tracker: no channel — give the target's channel "
                              "with configure --channel <n> (run recon first to "
                              "learn it)")
        self._channel = channel
        try:
            self._mon = radio.monitor_up(iface, mon=TRACKMON)
            radio.set_channel(self._mon, channel)
        except OSError as e:
            raise ModuleError(f"tracker: {e}")
        self._iface, self._error = iface, None
        self._reset_stats()
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        try:
            sock = sniff.open_monitor(self._mon)
        except OSError as e:
            self._error = str(e)
            return
        try:
            while not self._stop.is_set():
                for f in sniff.frames(sock, seconds=0.5, stop=self._stop.is_set):
                    rssi = observe_signal(f, self._target)
                    if rssi is not None:
                        self._ingest(rssi)
        finally:
            sock.close()

    def _ingest(self, rssi):
        """fold one RSSI sample into the rolling stats (pure given the sample)"""
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self._history.append({"ts": ts, "rssi": rssi})
        self._samples += 1
        self._last = rssi
        self._last_seen = ts
        self._smoothed = (rssi if self._smoothed is None
                          else _ALPHA * rssi + (1 - _ALPHA) * self._smoothed)
        self._min = rssi if self._min is None else min(self._min, rssi)
        self._max = rssi if self._max is None else max(self._max, rssi)

    def stop(self):
        self._stop.set()
        t = self._thread
        if t is not None:
            t.join(timeout=3)
        self._thread = None
        if self._mon is not None:
            radio.monitor_down(self._mon)
            self._mon = None
        if self._iface:
            radio.link_up(self._iface)

    def running(self):
        return self._thread is not None and self._thread.is_alive()

    # --- reads ---------------------------------------------------------

    def status(self):
        rssis = [h["rssi"] for h in self._history]
        return {
            "running": self.running(),
            "target": self._target,
            "channel": self._channel,
            "iface": self._iface,
            "samples": self._samples,
            "last": self._last,
            "smoothed": round(self._smoothed, 1) if self._smoothed is not None
            else None,
            "min": self._min,
            "max": self._max,
            "strength": strength_pct(self._smoothed),
            "trend": trend_of(rssis),
            "last_seen": self._last_seen,
            "history": list(self._history),
            "error": self._error,
        }


def _valid_mac(mac):
    parts = mac.split(":")
    if len(parts) != 6:
        return False
    try:
        return all(0 <= int(p, 16) <= 255 and len(p) == 2 for p in parts)
    except ValueError:
        return False
