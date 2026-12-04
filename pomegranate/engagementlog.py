# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The append-only engagement log.

Every action POMEGRANATE takes is recorded here, one JSON object per line, each
stamped with a wall-clock time (UTC, ISO-8601), a monotonic time, and — when
the modem has a fix — a GNSS position. The position is a placeholder for now
(``null``); it is filled once the core reads the modem's fix (a later M2
increment). The log is the evidence trail the report is built from, so it is
only ever appended to.
"""
import datetime
import json
import time

# the core registers a callable returning the current position (dict) or None —
# Location.current — so every log entry is geotagged (docs/ENGAGEMENT.md).
_pos_provider = None


def set_position_provider(fn):
    """register the position source (the core sets it to Location.current)"""
    global _pos_provider
    _pos_provider = fn


def _position():
    if _pos_provider is None:
        return None
    try:
        return _pos_provider()
    except Exception:
        return None


def entry(event):
    """wrap @event (a dict) with the standard stamps"""
    e = {
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "mono": round(time.monotonic(), 3),
        "pos": _position(),     # device position (modem GNSS or a manual fix)
    }
    e.update(event)
    return e


def append(path, event):
    with open(path, "a") as f:
        f.write(json.dumps(entry(event)) + "\n")


def read(path, limit=None):
    try:
        with open(path) as f:
            rows = [json.loads(line) for line in f if line.strip()]
    except OSError:
        return []
    return rows[-limit:] if limit else rows
