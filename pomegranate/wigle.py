# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""WiGLE CSV export of the recon survey (the wardriving interchange format).

The WiGLE Android app's CSV: a pre-header line, a column header, then one row per
access point — MAC, SSID, auth mode, when it was first seen, channel, RSSI, and
the position. Pure: it takes recon's access points (recon.py) and the device
position (location.py) and returns the CSV text, so the whole thing is host-tested.
Without a position fix the coordinate columns are left blank — the rest of the row
is still a useful survey, and a manual `set-location` fills the coordinates in.
"""
import datetime

HEADER = ("MAC,SSID,AuthMode,FirstSeen,Channel,RSSI,CurrentLatitude,"
          "CurrentLongitude,AltitudeMeters,AccuracyMeters,Type")


def _authmode(ap):
    """a WiGLE-style AuthMode tag from recon's security / suite"""
    suite = (ap.get("suite") or ap.get("security") or "").lower()
    if "wpa3" in suite or "sae" in suite:
        mode = "WPA3-SAE"
    elif "wpa2" in suite:
        mode = "WPA2-PSK-CCMP"
    elif "wpa" in suite:
        mode = "WPA-PSK"
    elif "wep" in suite:
        mode = "WEP"
    elif suite in ("open", "none", "opn", ""):
        mode = ""
    else:
        mode = suite.upper()
    return (f"[{mode}]" if mode else "") + "[ESS]"


def _first_seen(ap, default):
    ts = ap.get("first_seen")
    if isinstance(ts, (int, float)) and ts > 0:
        try:
            return datetime.datetime.fromtimestamp(
                ts, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        except (ValueError, OSError, OverflowError):
            pass
    return default


def _field(v):
    s = "" if v is None else str(v)
    if any(ch in s for ch in (",", '"', "\n", "\r")):
        return '"' + s.replace('"', '""') + '"'
    return s


def to_csv(access_points, position=None, now=None, app_release="0"):
    """the recon survey as WiGLE CSV text"""
    pos = position or {}
    lat, lon, alt = pos.get("lat"), pos.get("lon"), pos.get("alt")
    now = now or datetime.datetime.now(datetime.timezone.utc)
    default_seen = now.strftime("%Y-%m-%d %H:%M:%S")
    pre = (f"WigleWifi-1.4,appRelease={app_release},model=FlipperOne,"
           f"release=POMEGRANATE,device=pomegranate,display=,board=rk3576,"
           f"brand=Flipper")
    out = [pre, HEADER]
    for ap in access_points or []:
        ch = ap.get("channel")
        rssi = ap.get("signal")
        out.append(",".join([
            _field(ap.get("bssid")),
            _field(ap.get("ssid")),
            _field(_authmode(ap)),
            _field(_first_seen(ap, default_seen)),
            _field("" if ch is None else ch),
            _field("" if rssi is None else rssi),
            _field("" if lat is None else f"{lat:.7f}"),
            _field("" if lon is None else f"{lon:.7f}"),
            _field("" if alt is None else alt),
            "",                         # AccuracyMeters: unknown on this device
            "WIFI",
        ]))
    return "\n".join(out) + "\n"
