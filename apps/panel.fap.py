#!/usr/bin/env python3
# /// flipctl
# name = "POMEGRANATE"
# icon = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAA4AAAAOCAYAAAAfSC3RAAAAQElEQVR42mNgwAH+QwEDseA/DkCUJpJsJ8ZZGGqI9Q+GOlKcBxfDpgBfwMDFyNZItlMpChyyo4OiBEBRkiPFFgCy2u8R/tG9YAAAAABJRU5ErkJggg=="
# status = true
# ///
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The POMEGRANATE panel app — the on-device client, on the Flipper's screen.

POMEGRANATE is one core service (``pomegranated``) with modules behind it; the
clients in front only talk to the core's API (docs/ARCHITECTURE.md). This is the
first of the two clients: a FlipCTL app that reads the core over its Unix socket
and shows, at a glance, what the operator needs with no laptop. It transmits
nothing and changes nothing (yet — start/stop controls come next); it is a
reader.

Views, navigated with the soft keys:

- **Home** — the overview: the engagement, recon's picture (APs / stations /
  channel), the running modules, and the blue detectors' threats worst first.
  ``APs`` and ``Stations`` drill in; ``Refresh`` re-reads now.
- **Access points** — recon's AP table (SSID, channel, security).
- **Stations** — recon's station table (who is probing / associated).

Drawn with the ``flipctl`` package FlipCTL's Python Runtime carries, so it runs
on the device, not the host. The view logic is pure (``overview_rows`` /
``ap_rows`` / ``station_rows`` are functions of the core's replies, returning
abstract row tuples), so it is host-tested without that runtime
(tests/panel_unit.py); ``render`` is the thin map onto flipctl's widgets. The
``flipctl`` import is guarded so the module imports on the host for the test.
Labels are kept ASCII — the panel font has no glyph for the likes of a middle
dot, and raises on one mid-paint. Standard library only otherwise.
"""
import asyncio
import json
import os
import socket

try:
    import flipctl
except ImportError:                     # on the host (the unit test): no runtime
    flipctl = None

SOCK = os.environ.get("POMEGRANATE_SOCK", "/run/pomegranate/api.sock")
_OPS = ("status", "engagement", "modules", "recon", "apwatch", "deauthwatch")
_SEV_ORDER = {"high": 3, "medium": 2, "low": 1, "info": 0}


# --- the core client (a reader of the Unix-socket API) -------------------

class Client:
    """a minimal client of pomegranated's Unix-socket API: one request per
    connection, newline-terminated JSON (mirrors pomegranate.api.Client). It
    never raises — an unreachable core comes back as ``{"ok": False, ...}``."""

    def __init__(self, path=SOCK, timeout=5):
        self.path = path
        self.timeout = timeout

    def call(self, op, **args):
        req = dict(args)
        req["op"] = op
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(self.timeout)
        try:
            s.connect(self.path)
            s.sendall((json.dumps(req) + "\n").encode())
            s.shutdown(socket.SHUT_WR)
            buf = b""
            while b"\n" not in buf:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
            return (json.loads(buf.decode()) if buf.strip()
                    else {"ok": False, "error": "no reply"})
        except (OSError, ValueError) as e:
            return {"ok": False, "error": str(e)}
        finally:
            s.close()


def fetch_all(client):
    """read the handful of read-only ops the panel shows, in one go"""
    return {op: client.call(op) for op in _OPS}


# --- the views (pure: core replies -> abstract rows) ---------------------
# Each returns a list of row tuples rendered by render(): ("pair", label, value,
# dim), ("text", text, dim), ("rule",). Pure, so unit-tested without flipctl.

def _unreachable(replies):
    status = replies.get("status") or {}
    if status.get("ok"):
        return None
    return [("text", f"pomegranated: {status.get('error') or 'not reachable'}",
             False)]


def _findings(replies):
    """the blue detectors' current findings, worst first: (severity, kind, who)"""
    out = []
    for f in (replies.get("apwatch") or {}).get("findings") or []:
        who = f.get("ssid") or f.get("bssid") or "?"
        out.append((f.get("severity") or "info", f.get("kind") or "?", who))
    for f in (replies.get("deauthwatch") or {}).get("findings") or []:
        out.append((f.get("severity") or "info", f.get("kind") or "?",
                    f.get("bssid") or "?"))
    out.sort(key=lambda t: -_SEV_ORDER.get(t[0], 0))
    return out


def overview_rows(replies):
    """the home overview."""
    bad = _unreachable(replies)
    if bad:
        return bad
    rows = []
    eng = (replies.get("engagement") or {}).get("engagement")
    rows.append(("pair", "Engagement", eng.get("name") if eng else "none (idle)",
                 False))
    rec = replies.get("recon") or {}
    rst = rec.get("status") or {}
    if rst.get("scanning"):
        aps = len(rec.get("access_points") or [])
        sta = len(rec.get("stations") or [])
        rows.append(("pair", "Recon", f"{aps} APs, {sta} stations", False))
        rows.append(("pair", "Channel", str(rst.get("channel") or "-"), True))
    else:
        rows.append(("pair", "Recon", "off", False))
    mods = (replies.get("modules") or {}).get("modules") or []
    running = [m.get("name") for m in mods if m.get("running")]
    rows.append(("pair", "Running", ", ".join(running) if running else "none",
                 True))
    rows.append(("rule",))
    findings = _findings(replies)
    if findings:
        for sev, kind, who in findings[:6]:
            rows.append(("pair", sev.upper(), f"{kind} {who}", False))
        if len(findings) > 6:
            rows.append(("text", f"... and {len(findings) - 6} more", True))
    else:
        rows.append(("text", "No threats detected", True))
    return rows


def ap_rows(replies):
    """recon's access points, one row each: SSID -> channel + security."""
    bad = _unreachable(replies)
    if bad:
        return bad
    aps = (replies.get("recon") or {}).get("access_points") or []
    if not aps:
        return [("text", "No access points seen", True)]
    rows = []
    for a in aps[:13]:
        ssid = (a.get("ssid") or "<hidden>")[:18]
        sec = a.get("suite") or a.get("security") or "?"
        ch = a.get("channel")
        rows.append(("pair", ssid, f"c{ch if ch is not None else '?'} {sec}",
                     False))
    if len(aps) > 13:
        rows.append(("text", f"... and {len(aps) - 13} more", True))
    return rows


def station_rows(replies):
    """recon's stations, one row each: MAC -> what it is doing."""
    bad = _unreachable(replies)
    if bad:
        return bad
    sta = (replies.get("recon") or {}).get("stations") or []
    if not sta:
        return [("text", "No stations seen", True)]
    rows = []
    for s in sta[:13]:
        mac = s.get("mac") or "?"
        if s.get("associated"):
            note = "-> " + str(s["associated"])[-8:]
        elif s.get("probes"):
            n = len(s["probes"])
            note = f"probes {n}"
        else:
            note = ""
        rows.append(("pair", mac, note, False))
    if len(sta) > 13:
        rows.append(("text", f"... and {len(sta) - 13} more", True))
    return rows


# --- rendering (the thin map onto flipctl; runs only on the device) ------

def render(rows):
    out = []
    for r in rows:
        if r[0] == "pair":
            out.append(flipctl.pair(r[1], r[2], dim=r[3]))
        elif r[0] == "text":
            out.append(flipctl.text(r[1], dim=r[2]))
        elif r[0] == "rule":
            out.append(flipctl.rule())
    return out


def main():
    # One Detail whose rows switch by state["view"] — the single-view shape that
    # renders reliably, rather than several views and show() (which draws blank).
    client = Client()
    state = {"replies": {"status": {"ok": False, "error": "starting"}},
             "view": "home",
             "rows": [("text", "Reading pomegranated...", True)]}
    views = {"home": overview_rows, "aps": ap_rows, "stations": station_rows}

    def recompute():
        state["rows"] = views.get(state["view"], overview_rows)(state["replies"])

    app = flipctl.Detail(rows=lambda: render(state["rows"]),
                         buttons=["Home", "APs", "", "Stations", "Refresh"])
    now = {"flag": False}

    @app.on_key
    def _(key):
        if key is flipctl.Key.VIEW:
            state["view"] = "aps"
        elif key is flipctl.Key.EDIT:
            state["view"] = "stations"
        elif key is flipctl.Key.RUN:
            now["flag"] = True
        elif key in (flipctl.Key.BACK, flipctl.Key.ESCAPE):
            if state["view"] == "home":
                return False              # home + Back: let FlipCTL close the app
            state["view"] = "home"
        else:
            return False
        recompute()
        app.redraw()
        return True

    async def loop():
        while True:
            state["replies"] = await asyncio.to_thread(fetch_all, client)
            recompute()
            app.redraw()
            for _ in range(20):               # ~2 s, or Refresh now
                if now["flag"]:
                    break
                await asyncio.sleep(0.1)
            now["flag"] = False

    app.run(loop())


if __name__ == "__main__":
    main()
