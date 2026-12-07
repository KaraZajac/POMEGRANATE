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
nothing itself; it reads the core and can start or stop a module through it (the
core's transmit gate still decides).

Five screens. **Next** (View) cycles through them, **Back** returns home (and
closes the app from home), **Refresh** re-reads now:

- **Home** — the overview: the engagement, recon's picture (APs / stations /
  channel), the running modules, and the blue detectors' threats worst first.
- **Access points** — recon's AP table (SSID, channel, security).
- **Stations** — recon's station table (who is probing / associated).
- **Modules** — every module with its running state; **Cur** picks one and
  **Tog** starts or stops it (the core's gate still decides; a refusal shows at
  the top).
- **Captures** — the evidence: handshakes / PMKIDs, captive-portal logins, and
  enterprise (EAP) credentials — each by what it is and a short hash, never the
  plaintext.

Drawn with the ``flipctl`` package FlipCTL's Python Runtime carries, so it runs
on the device, not the host. The view logic is pure (``overview_rows`` /
``ap_rows`` / ``station_rows`` / ``modules_rows`` / ``capture_rows`` are
functions of the core's replies returning abstract row tuples, and
``toggle_module`` is the one write), so it is host-tested without that runtime
(tests/panel_unit.py); ``render`` is the thin map onto flipctl's widgets. The
``flipctl`` import is guarded so the module imports on the host for the test.
Labels are kept ASCII — the panel font has no glyph for the likes of a middle
dot, and raises on one mid-paint. It is one ``Detail`` whose rows switch by a
``view`` state, since several views + ``show()`` draw blank on the device.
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
_OPS = ("status", "engagement", "modules", "recon", "apwatch", "deauthwatch",
        "capture", "portal", "eviltwin", "datawall", "clientscan", "tracker")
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
    """read the read-only ops the panel shows, in one go"""
    return {op: client.call(op) for op in _OPS}


# --- the views (pure: core replies -> abstract rows) ---------------------
# Each returns row tuples rendered by render(): ("pair", label, value, dim),
# ("text", text, dim), ("rule",). Pure, so unit-tested without flipctl.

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


def _screen(title, rows):
    """prepend a screen title and a rule, so the operator always knows which
    screen Next has cycled to (the five screens otherwise look alike)."""
    return [("text", title, False), ("rule",)] + rows


def overview_rows(replies):
    """the home overview: the engagement, the air, the device, the threats —
    one status block, a rule, then the blue detectors' findings worst-first."""
    bad = _unreachable(replies)
    if bad:
        return bad
    rows = []
    eng_reply = replies.get("engagement") or {}
    eng = eng_reply.get("engagement")
    rows.append(("pair", "Engagement", eng.get("name") if eng else "none (idle)",
                 False))
    if eng:
        # the transmit gate at a glance: the one fact that decides every red
        # module (whether this engagement may put energy on the air)
        rows.append(("pair", "Transmit",
                     "may transmit" if eng_reply.get("can_transmit")
                     else "read-only",
                     not eng_reply.get("can_transmit")))
    rec = replies.get("recon") or {}
    rst = rec.get("status") or {}
    if rst.get("scanning"):
        aps = len(rec.get("access_points") or [])
        sta = len(rec.get("stations") or [])
        rows.append(("pair", "Recon", f"{aps} APs, {sta} stations", False))
        rows.append(("pair", "Channel", str(rst.get("channel") or "-"), True))
    else:
        rows.append(("pair", "Recon", "off", False))
    up = (replies.get("status") or {}).get("uplink") or {}
    if up.get("active") or up.get("available") is not None:
        uv = up.get("active") or "none"
        if up.get("active") and up.get("forward"):
            uv += " (fwd)"
        rows.append(("pair", "Uplink", uv, True))
    mods = (replies.get("modules") or {}).get("modules") or []
    running = [m.get("name") for m in mods if m.get("running")]
    rows.append(("pair", "Running", ", ".join(running) if running else "none",
                 True))
    # the new active-recon views, when live — glanceable on the device itself
    dw = (replies.get("datawall") or {}).get("status") or {}
    if dw.get("running"):
        rows.append(("pair", "Data wall",
                     f"{dw.get('total', 0)} obs, {dw.get('clients', 0)} cli", True))
    tk = (replies.get("tracker") or {}).get("status") or {}
    if tk.get("running") and tk.get("last") is not None:
        rows.append(("pair", "Track",
                     f"{tk.get('last')}dBm {tk.get('trend') or ''}".strip(), True))
    # fail-closed: an empty allow-list keeps everything out of scope, so no
    # module may transmit — surface it where the operator will see it
    allow = ((eng or {}).get("scope") or {}).get("allow") or {}
    if eng and not any(allow.get(k) for k in allow):
        rows.append(("text", "! Allow-list empty - nothing in scope", True))
    rows.append(("rule",))
    findings = _findings(replies)
    if findings:
        for sev, kind, who in findings[:6]:
            rows.append(("pair", sev.upper(), f"{kind} {who}", False))
        if len(findings) > 6:
            rows.append(("text", f"... and {len(findings) - 6} more", True))
    else:
        rows.append(("text", "No threats detected", True))
    return _screen("OVERVIEW", rows)


def ap_rows(replies):
    """recon's access points, one row each: SSID -> channel + security."""
    bad = _unreachable(replies)
    if bad:
        return bad
    aps = (replies.get("recon") or {}).get("access_points") or []
    title = f"ACCESS POINTS ({len(aps)})"
    if not aps:
        return _screen(title, [("text", "No access points seen", True)])
    rows = []
    for a in aps[:13]:
        ssid = (a.get("ssid") or "<hidden>")[:18]
        sec = a.get("suite") or a.get("security") or "?"
        ch = a.get("channel")
        rows.append(("pair", ssid, f"c{ch if ch is not None else '?'} {sec}",
                     False))
    if len(aps) > 13:
        rows.append(("text", f"... and {len(aps) - 13} more", True))
    return _screen(title, rows)


def station_rows(replies):
    """recon's stations, one row each: MAC -> what it is doing."""
    bad = _unreachable(replies)
    if bad:
        return bad
    sta = (replies.get("recon") or {}).get("stations") or []
    title = f"STATIONS ({len(sta)})"
    if not sta:
        return _screen(title, [("text", "No stations seen", True)])
    rows = []
    for s in sta[:13]:
        mac = s.get("mac") or "?"
        if s.get("associated"):
            note = "-> " + str(s["associated"])[-8:]
        elif s.get("probes"):
            note = f"probes {len(s['probes'])}"
        else:
            note = ""
        rows.append(("pair", mac, note, False))
    if len(sta) > 13:
        rows.append(("text", f"... and {len(sta) - 13} more", True))
    return _screen(title, rows)


def modules_rows(replies, sel, note=None):
    """the modules with a cursor on @sel; @note (the last action's feedback) is
    shown at the top so it is not scrolled off below the list."""
    bad = _unreachable(replies)
    if bad:
        return bad
    mods = (replies.get("modules") or {}).get("modules") or []
    running = sum(1 for m in mods if m.get("running"))
    title = f"MODULES ({running}/{len(mods)})"
    if not mods:
        return _screen(title, [("text", "No modules", True)])
    sel = sel % len(mods)
    rows = []
    if note:
        rows.append(("text", note, False))
        rows.append(("rule",))
    for i, m in enumerate(mods):
        mark = ">" if i == sel else " "
        rows.append(("pair", f"{mark} {m.get('name', '?')}",
                     "running" if m.get("running") else "stopped", i != sel))
    return _screen(title, rows)


def capture_rows(replies):
    """the evidence across the red modules: handshakes / PMKIDs (capture),
    captive-portal logins (portal), and enterprise EAP credentials (eviltwin) —
    each by what it is and a short hash, never the plaintext."""
    bad = _unreachable(replies)
    if bad:
        return bad
    cap = (replies.get("capture") or {}).get("captures") or []
    plog = (replies.get("portal") or {}).get("captures") or []
    eap = (replies.get("eviltwin") or {}).get("captures") or []
    title = f"CAPTURES ({len(cap) + len(plog) + len(eap)})"
    if not (cap or plog or eap):
        return _screen(title, [("text", "No captures yet", True)])
    rows = []
    if cap:                                             # handshakes / PMKIDs
        rows.append(("text", "Handshakes / PMKIDs", True))
        for c in cap:
            what = f"{c.get('kind', '?')} {c.get('essid') or c.get('ap') or '?'}"
            rows.append(("pair", what[:20], (c.get("hash") or "")[:8], False))
    if plog:                                            # captive-portal logins
        rows.append(("text", "Portal logins", True))
        for c in plog:
            rows.append(("pair", f"login {c.get('username') or '?'}"[:20],
                         (c.get("hash") or "")[:8], False))
    if eap:                                             # enterprise EAP creds
        rows.append(("text", "EAP credentials", True))
        for c in eap:
            rows.append(("pair", f"eap {c.get('username') or '?'}"[:20],
                         (c.get("essid") or "")[:12], False))
    return _screen(title, rows)


def toggle_module(client, replies, sel):
    """start the selected module if stopped, stop it if running; return a short
    feedback string (the core's transmit gate still decides for red modules)."""
    mods = (replies.get("modules") or {}).get("modules") or []
    if not mods:
        return "no modules"
    m = mods[sel % len(mods)]
    name = m.get("name", "?")
    if m.get("running"):
        r = client.call("module.stop", name=name)
        return (f"stopped {name}" if r.get("ok")
                else f"stop {name}: {r.get('error', 'failed')}")
    r = client.call("module.start", name=name)
    return (f"started {name}" if r.get("ok")
            else f"{name}: {r.get('error', 'refused')}")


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


# the screens, in the order Next cycles through them
SCREENS = ("home", "aps", "stations", "modules", "captures")


def main():
    # One Detail whose rows switch by state["view"] — the single-view shape that
    # renders reliably, rather than several views and show() (which draws blank).
    client = Client()
    state = {"replies": {"status": {"ok": False, "error": "starting"}},
             "view": "home", "sel": 0, "note": None,
             "rows": [("text", "Reading pomegranated...", True)]}

    def nmods():
        return len((state["replies"].get("modules") or {}).get("modules") or [])

    def recompute():
        v, r = state["view"], state["replies"]
        state["rows"] = {
            "aps": lambda: ap_rows(r),
            "stations": lambda: station_rows(r),
            "modules": lambda: modules_rows(r, state["sel"], state["note"]),
            "captures": lambda: capture_rows(r),
        }.get(v, lambda: overview_rows(r))()

    app = flipctl.Detail(rows=lambda: render(state["rows"]),
                         buttons=["Back", "Next", "Tog", "Cur", "Refresh"])
    now = {"flag": False}

    @app.on_key
    def _(key):
        v = state["view"]
        if key is flipctl.Key.RUN:                # Refresh (any view)
            now["flag"] = True
            return True
        if key in (flipctl.Key.BACK, flipctl.Key.ESCAPE):
            if v == "home":
                return False                      # home + Back: FlipCTL closes it
            state["view"], state["note"] = "home", None
        elif key is flipctl.Key.VIEW:             # Next: cycle the screens
            state["view"] = SCREENS[(SCREENS.index(v) + 1) % len(SCREENS)]
            state["sel"], state["note"] = 0, None
        elif v == "modules" and key is flipctl.Key.EDIT:   # Cur: next module
            state["sel"] = (state["sel"] + 1) % max(1, nmods())
            state["note"] = None
        elif v == "modules" and key is flipctl.Key.OK:     # Tog: start / stop
            state["note"] = toggle_module(client, state["replies"], state["sel"])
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
            for _ in range(20):                   # ~2 s, or Refresh now
                if now["flag"]:
                    break
                await asyncio.sleep(0.1)
            now["flag"] = False

    app.run(loop())


if __name__ == "__main__":
    main()
