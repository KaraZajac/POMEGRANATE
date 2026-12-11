# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The device's position, for geotagging the evidence trail.

A professional engagement's captures should record *where* they were taken — the
client report and a WiGLE export both want it. The fix is **NMEA 0183** off a
serial GNSS source: the 5G modem's GNSS, a ``/dev/gnss*`` node, or a **USB GPS
puck** — all stream the same GGA / RMC sentences, so one code path reads any of
them. A dedicated ``/dev/gnss*`` is auto-discovered; a puck or the modem's NMEA
tty is pointed at by name with ``$POMEGRANATE_GNSS_DEV=/dev/ttyACM0`` (not blindly
probed, since reading a serial port changes its line discipline and the wrong one
could be the modem's AT port). A puck needs nothing on plug-in; the modem usually
needs its AT ``+QGPS`` turned on first, out of band. Without a GNSS source, the
operator sets a **manual** site fix.

Because ``engagementlog`` stamps *every* log entry with the current fix, reading
the serial line on each call would block every write — so a background poller
reads NMEA on an interval and caches the latest fix; ``current()`` returns the
cached one when it is fresh, else the manual fix, else None. The NMEA parser is
pure and host-tested; the serial read and the poller are isolated I/O, best
effort. ``POMEGRANATE_GNSS='lat,lon[,alt]'`` injects a fix for tests and for a
bridge (e.g. a gpsd shim) to feed, and wins when set.
"""
import datetime
import glob
import os
import threading
import time

_FIX_TTL = 30.0                 # a cached GNSS fix older than this is stale
_POLL = 5.0                     # seconds between background NMEA reads
_DEFAULT_BAUD = 9600            # most NMEA; cdc-acm pucks ignore it, the modem may differ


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


# --- NMEA 0183 (pure) -----------------------------------------------------

def nmea_checksum_ok(sentence):
    """does @sentence ('$....*HH') carry a valid NMEA XOR checksum?"""
    s = sentence.strip()
    if not s.startswith("$") or "*" not in s:
        return False
    body, _, cs = s[1:].partition("*")
    try:
        want = int(cs[:2], 16)
    except ValueError:
        return False
    got = 0
    for ch in body:
        got ^= ord(ch)
    return got == want


def _dm_to_deg(dm, hemi):
    """an NMEA ddmm.mmmm (or dddmm.mmmm) + hemisphere -> signed decimal degrees"""
    if not dm:
        return None
    try:
        v = float(dm)
    except ValueError:
        return None
    deg = int(v // 100)
    dec = deg + (v - deg * 100) / 60.0
    if hemi in ("S", "s", "W", "w"):
        dec = -dec
    return dec


def parse_nmea(text):
    """a GNSS fix from NMEA 0183 @text, or None. Reads GGA (lat/lon/altitude/
    fix-quality/satellites) and RMC (lat/lon/validity), each checksum-verified,
    and returns the best valid fix as ``{lat, lon, alt, sats?}``. Pure — any
    talker id (GP/GN/GL/GA/GB) is accepted. Out-of-range coordinates are dropped."""
    lat = lon = alt = sats = None
    for raw in text.replace("\r", "\n").split("\n"):
        s = raw.strip()
        if not s.startswith("$") or not nmea_checksum_ok(s):
            continue
        f = s[1:].split("*", 1)[0].split(",")
        kind = f[0][-3:] if len(f[0]) >= 5 else ""      # strip the 2-char talker
        if kind == "GGA" and len(f) >= 10 and f[6] not in ("", "0"):
            la, lo = _dm_to_deg(f[2], f[3]), _dm_to_deg(f[4], f[5])
            if la is not None and lo is not None:
                lat, lon = la, lo
                try:
                    alt = float(f[9]) if f[9] else alt
                except ValueError:
                    pass
                try:
                    sats = int(f[7]) if f[7] else sats
                except ValueError:
                    pass
        elif kind == "RMC" and len(f) >= 7 and f[2] in ("A", "a") and lat is None:
            la, lo = _dm_to_deg(f[3], f[4]), _dm_to_deg(f[5], f[6])
            if la is not None and lo is not None:
                lat, lon = la, lo
    if lat is None or lon is None:
        return None
    try:
        parse_latlon(lat, lon)                          # range-validate
    except (ValueError, TypeError):
        return None
    out = {"lat": lat, "lon": lon, "alt": alt}
    if sats is not None:
        out["sats"] = sats
    return out


# --- the serial GNSS source (isolated I/O) --------------------------------

def discover_gnss():
    """candidate serial GNSS devices. An explicit ``$POMEGRANATE_GNSS_DEV`` comes
    first — point it at a USB puck (``/dev/ttyACM0``, ``/dev/ttyUSB0``) or the
    modem's NMEA port — then any dedicated ``/dev/gnss*`` node is auto-discovered.

    Deliberately conservative: it does **not** blindly probe every ``ttyACM`` /
    ``ttyUSB``, because ``read_nmea`` sets the port's line discipline (``tcsetattr``)
    and the wrong one could be the modem's AT port or a console. A puck or the
    modem's GNSS tty is opted into by name; a dedicated ``gnss`` node is
    purpose-built and safe to read."""
    out = []
    env = os.environ.get("POMEGRANATE_GNSS_DEV")
    if env:
        out.append(env)
    out += sorted(glob.glob("/dev/gnss*"))
    seen, uniq = set(), []
    for d in out:
        if d and d not in seen:
            seen.add(d)
            uniq.append(d)
    return uniq


def _configure_tty(fd, baud):
    """best-effort raw N81 @baud on @fd (a USB-serial puck needs the baud set; a
    cdc-acm puck and most /dev/gnss nodes ignore it). Never raises."""
    try:
        import termios
        a = termios.tcgetattr(fd)
        bconst = getattr(termios, f"B{baud}", termios.B9600)
        a[0] = termios.IGNPAR                            # iflag
        a[1] = 0                                         # oflag
        a[2] = (termios.CS8 | termios.CREAD | termios.CLOCAL)  # cflag
        a[3] = 0                                         # lflag (raw)
        a[4] = a[5] = bconst                             # ispeed, ospeed
        termios.tcsetattr(fd, termios.TCSANOW, a)
    except Exception:                                    # noqa: BLE001
        pass


def read_nmea(device, baud=_DEFAULT_BAUD, seconds=2.0, maxbytes=65536):
    """read up to @seconds of NMEA text from @device (a serial GNSS source).
    Best effort; returns the text read (maybe empty). Non-blocking, so a device
    that is not a GPS just yields nothing. Isolated I/O — never raises."""
    import select
    try:
        fd = os.open(device, os.O_RDONLY | os.O_NONBLOCK)
    except OSError:
        return ""
    _configure_tty(fd, baud)
    buf, end = b"", time.monotonic() + seconds
    try:
        while time.monotonic() < end and len(buf) < maxbytes:
            left = end - time.monotonic()
            if left <= 0:
                break
            r, _, _ = select.select([fd], [], [], left)
            if not r:
                break
            try:
                chunk = os.read(fd, 4096)
            except (BlockingIOError, OSError):
                break
            if not chunk:
                break
            buf += chunk
            if b"GGA" in buf and (b"RMC" in buf or buf.count(b"GGA") >= 2):
                break                                    # enough for a fix
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return buf.decode("ascii", "replace")


# --- the position: manual fix, cached GNSS, or injected -------------------

class Location:
    """the current position: a live GNSS fix (from the modem, a /dev/gnss node,
    or a USB puck, read in the background) when fresh, else a manual site fix"""

    def __init__(self, device=None, baud=_DEFAULT_BAUD, poll=_POLL):
        self._lock = threading.Lock()
        self._manual = None            # {"lat","lon","alt","label","ts"} or None
        self._fix = None               # last cached GNSS fix, or None
        self._fix_mono = 0.0           # when it was read (time.monotonic())
        self._device = device          # pinned device, or None to auto-discover
        self._found = None             # the device the poller is reading from
        self._baud = baud
        self._poll = poll
        self._stop = threading.Event()
        self._thread = None

    # --- the manual site fix -------------------------------------------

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

    # --- the background GNSS poller ------------------------------------

    def start_gnss(self):
        """begin reading the serial GNSS source in the background (the core calls
        this at startup). No-op if already running or if the env injection is in
        use (tests / a bridge feed the fix directly then)."""
        if self._thread is not None or os.environ.get("POMEGRANATE_GNSS"):
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._thread.start()

    def stop_gnss(self):
        self._stop.set()
        t = self._thread
        if t is not None:
            t.join(timeout=3)
        self._thread = None

    def _poll_loop(self):
        while not self._stop.is_set():
            fix = self._read_once()
            if fix is not None:
                with self._lock:
                    self._fix, self._fix_mono = fix, time.monotonic()
            self._stop.wait(self._poll)

    def _read_once(self):
        """one read: the pinned device, else each discovered candidate until one
        parses; the working device is remembered. Returns a fix or None."""
        cands = [self._found] if self._found else \
            ([self._device] if self._device else discover_gnss())
        for dev in cands:
            if not dev:
                continue
            fix = parse_nmea(read_nmea(dev, self._baud))
            if fix is not None:
                self._found = dev
                return fix
        self._found = None             # the pinned device went away; rediscover
        return None

    # --- reads ---------------------------------------------------------

    def _gnss(self):
        """the GNSS fix to use now: the injected one (tests / a bridge) if set,
        else the background-cached one while it is fresh. None otherwise."""
        raw = os.environ.get("POMEGRANATE_GNSS")
        if raw:
            try:
                p = [x.strip() for x in raw.split(",")]
                la, lo = parse_latlon(p[0], p[1])
                alt = float(p[2]) if len(p) > 2 and p[2] else None
                return {"lat": la, "lon": lo, "alt": alt, "ts": _now_iso()}
            except (ValueError, TypeError, IndexError):
                return None
        with self._lock:
            fix, mono = self._fix, self._fix_mono
        if fix is not None and (time.monotonic() - mono) <= _FIX_TTL:
            return {**fix, "ts": _now_iso()}
        return None

    def current(self):
        """the position to stamp now: a fresh GNSS fix if present, else the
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
