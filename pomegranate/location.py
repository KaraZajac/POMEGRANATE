# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The device's position, for geotagging the evidence trail.

A professional engagement's captures should record *where* they were taken — the
client report and a WiGLE export both want it. The fix comes from the 5G modem's
GNSS when the core can read one; until then, and on the emulator (which has no
GNSS), the operator sets a **manual** position for the site. The engagement log
stamps every entry with the current fix (``engagementlog`` calls ``current()``),
so each capture carries its location.

Pure except for the best-effort GNSS read, which is isolated and returns None
when no source is present — so the logic is host-tested. ``POMEGRANATE_GNSS``
(``"lat,lon[,alt]"``) injects a fix for tests and for a modem bridge to feed.
"""
import datetime
import os
import threading


def _now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def parse_latlon(lat, lon):
    """(lat, lon) as floats, validated; raises ValueError/TypeError otherwise"""
    if lat is None or lon is None:
        raise ValueError("a position needs both a latitude and a longitude")
    la, lo = float(lat), float(lon)
    if not (-90.0 <= la <= 90.0):
        raise ValueError(f"latitude {la} is out of range (-90..90)")
    if not (-180.0 <= lo <= 180.0):
        raise ValueError(f"longitude {lo} is out of range (-180..180)")
    return la, lo


class Location:
    """the current position: a manual site fix, or the modem's GNSS when present"""

    def __init__(self):
        self._lock = threading.Lock()
        self._manual = None            # {"lat","lon","alt","label","ts"} or None

    def set_manual(self, lat, lon, alt=None, label=None):
        la, lo = parse_latlon(lat, lon)
        fix = {"lat": la, "lon": lo,
               "alt": (float(alt) if alt not in (None, "") else None),
               "label": (str(label) if label else None), "ts": _now_iso()}
        with self._lock:
            self._manual = fix
        return fix

    def clear(self):
        with self._lock:
            self._manual = None

    def _gnss(self):
        """a modem GNSS fix, or None. Isolated I/O; None on the emulator (no
        GNSS). ``POMEGRANATE_GNSS='lat,lon[,alt]'`` injects one."""
        raw = os.environ.get("POMEGRANATE_GNSS")
        if not raw:
            return None
        try:
            parts = [p.strip() for p in raw.split(",")]
            la, lo = parse_latlon(parts[0], parts[1])
            alt = float(parts[2]) if len(parts) > 2 and parts[2] else None
            return {"lat": la, "lon": lo, "alt": alt, "ts": _now_iso()}
        except (ValueError, TypeError, IndexError):
            return None

    def current(self):
        """the position to stamp now: GNSS if the modem has a fix, else the
        manual site fix, else None. Always carries a ``source``."""
        g = self._gnss()
        if g is not None:
            return {**g, "label": None, "source": "gnss"}
        with self._lock:
            m = self._manual
        if m is not None:
            return {**m, "source": "manual"}
        return None

    def available(self):
        """is any position source present (a manual fix or a GNSS fix)?"""
        return self.current() is not None

    def gnss_available(self):
        return self._gnss() is not None
