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
and shows, at a glance, the engagement, recon's live picture, which modules are
running, and — the point of the blue side — the threats the detectors have
raised, worst first. It transmits nothing and changes nothing; it is a reader.

It is drawn with the ``flipctl`` package FlipCTL's Python Runtime carries (the
catalogue's "Python Runtime"), so it runs on the device, not on the host:

    ./flipperoneemu run -n dev --linux --net --detach
    ./flipperoneemu app install apps/panel.fap.py --folder Dev --open
    # Refresh re-reads the core now; Close leaves; it re-reads every 2 s.

The view is split in two so its logic is testable without that runtime:
``overview_rows()`` is a pure function of the core's replies returning abstract
row tuples (tests/panel_unit.py checks it with no flipctl and no emulator), and
``render()`` is the thin map from those tuples onto flipctl's widgets. The
``flipctl`` import is guarded so the module imports on the host for the test.
Standard library only otherwise.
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
    never raises — an unreachable core comes back as ``{"ok": False, ...}`` so
    the panel can say so."""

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
    """read the handful of read-only ops the overview needs, in one go"""
    return {op: client.call(op) for op in _OPS}


# --- the view (pure: core replies -> abstract rows) ----------------------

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
    """the overview as abstract row tuples, rendered by render(). Kinds:
    ("pair", label, value, dim), ("text", text, dim), ("rule",). Pure, so it is
    unit-tested without the flipctl runtime."""
    status = replies.get("status") or {}
    if not status.get("ok"):
        return [("text", f"pomegranated: {status.get('error') or 'not reachable'}",
                 False)]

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
    client = Client()
    state = {"rows": [("text", "Reading pomegranated...", True)]}
    app = flipctl.Detail(rows=lambda: render(state["rows"]),
                         buttons=["Close", "", "", "", "Refresh"])
    now = {"flag": False}

    @app.on_key
    def _(key):
        if key is flipctl.Key.RUN:            # Refresh
            now["flag"] = True
            return True
        return False

    async def loop(redraw):
        while True:
            state["rows"] = overview_rows(await asyncio.to_thread(fetch_all,
                                                                 client))
            redraw()
            for _ in range(20):               # ~2 s, or Refresh now
                if now["flag"]:
                    break
                await asyncio.sleep(0.1)
            now["flag"] = False

    app.run(loop(app.redraw))


if __name__ == "__main__":
    main()
