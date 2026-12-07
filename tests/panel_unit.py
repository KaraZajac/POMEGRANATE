#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Host checks for the panel app (no emulator, no flipctl runtime, under a sec).

The panel app (apps/panel.fap.py) renders with flipctl on the device, but its
substance — turning the core's replies into an overview, and talking to the
core's Unix socket — is pure and testable here. The file is loaded with its
flipctl import guarded (so it imports on the host), and we check:
 - overview_rows() is a faithful function of the core's replies: an unreachable
   core, an idle core, an active one with recon counts and running modules, the
   blue findings shown worst-first, and capped past six;
 - the inline Client round-trips a request/reply against a fake socket and turns
   an unreachable core into a soft error, never a raise;
 - the FlipCTL frontmatter is well-formed (a name and a valid PNG icon).

Standard library only.
"""
import base64
import importlib.util
import json
import os
import pathlib
import re
import socket
import sys
import threading

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = REPO / "apps" / "panel.fap.py"


def load_panel():
    spec = importlib.util.spec_from_file_location("pompanel", APP)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def fake_server(addr, reply):
    """a one-shot AF_UNIX server (abstract address) that records the request and
    sends @reply; returns (box, thread)."""
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(addr)
    srv.listen(1)
    box = {}

    def serve():
        try:
            conn, _ = srv.accept()
            data = b""
            while b"\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
            box["req"] = data
            conn.sendall((json.dumps(reply) + "\n").encode())
            conn.close()
        finally:
            srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return box, t


def main():
    checks = []

    def c(name, cond, detail=""):
        checks.append((name, bool(cond), detail))

    panel = load_panel()

    # --- overview_rows (pure) ---------------------------------------------
    r = panel.overview_rows({"status": {"ok": False, "error": "boom"}})
    c("an unreachable core shows one line and nothing else",
      r == [("text", "pomegranated: boom", False)], f"r={r}")
    r0 = panel.overview_rows({})
    c("a missing status is treated as unreachable",
      len(r0) == 1 and r0[0][0] == "text" and "not reachable" in r0[0][1],
      f"r0={r0}")

    idle = {"status": {"ok": True},
            "engagement": {"ok": True, "engagement": None},
            "modules": {"ok": True, "modules": []},
            "recon": {"ok": True, "status": {"scanning": False}},
            "apwatch": {"ok": True, "findings": []},
            "deauthwatch": {"ok": True, "findings": []}}
    r = panel.overview_rows(idle)
    c("idle: engagement none, recon off, running none, no threats",
      ("pair", "Engagement", "none (idle)", False) in r and
      ("pair", "Recon", "off", False) in r and
      ("pair", "Running", "none", True) in r and
      ("text", "No threats detected", True) in r, f"r={r}")

    active = {"status": {"ok": True},
              "engagement": {"ok": True, "engagement": {"name": "jobA"}},
              "modules": {"ok": True, "modules": [
                  {"name": "recon", "running": True},
                  {"name": "apwatch", "running": True},
                  {"name": "deauthwatch", "running": True},
                  {"name": "rogue-ap", "running": False}]},
              "recon": {"ok": True,
                        "status": {"scanning": True, "channel": 6},
                        "access_points": [{}, {}, {}, {}],
                        "stations": [{}, {}, {}]},
              "apwatch": {"ok": True, "findings": [
                  {"severity": "high", "kind": "open-twin", "ssid": "CorpNet"}]},
              "deauthwatch": {"ok": True, "findings": [
                  {"severity": "high", "kind": "deauth-flood",
                   "bssid": "02:00:00:50:4f:4d"}]}}
    r = panel.overview_rows(active)
    c("active: engagement, recon counts + channel, running modules",
      ("pair", "Engagement", "jobA", False) in r and
      ("pair", "Recon", "4 APs, 3 stations", False) in r and
      ("pair", "Channel", "6", True) in r and
      ("pair", "Running", "recon, apwatch, deauthwatch", True) in r, f"r={r}")
    c("active: both detectors' findings appear as HIGH rows",
      ("pair", "HIGH", "open-twin CorpNet", False) in r and
      ("pair", "HIGH", "deauth-flood 02:00:00:50:4f:4d", False) in r, f"r={r}")

    # the data wall and the tracker surface on the overview only while live
    c("overview omits the data wall / tracker rows when they are not running",
      not any(row[0] == "pair" and row[1] in ("Data wall", "Track") for row in r))
    live = dict(active)
    live["datawall"] = {"ok": True, "status": {"running": True, "total": 42,
                                               "clients": 3}}
    live["tracker"] = {"ok": True, "status": {"running": True, "last": -58,
                                              "trend": "closer"}}
    rl = panel.overview_rows(live)
    c("active: a running data wall shows its observation / client counts",
      ("pair", "Data wall", "42 obs, 3 cli", True) in rl, f"rl={rl}")
    c("active: a running tracker shows the target's RSSI and trend",
      ("pair", "Track", "-58dBm closer", True) in rl, f"rl={rl}")
    # a tracker that is running but has not heard the target yet adds no row
    waiting = dict(active)
    waiting["tracker"] = {"ok": True, "status": {"running": True, "last": None}}
    c("a tracker with no sample yet adds no row",
      not any(row[0] == "pair" and row[1] == "Track"
              for row in panel.overview_rows(waiting)))

    mix = dict(active)
    mix["apwatch"] = {"ok": True, "findings": [
        {"severity": "low", "kind": "duplicate-ssid", "ssid": "Cafe"}]}
    mix["deauthwatch"] = {"ok": True, "findings": [
        {"severity": "high", "kind": "deauth-flood", "bssid": "aa:bb"}]}
    rows = panel.overview_rows(mix)
    alerts = [row for row in rows if row[0] == "pair" and
              row[1] in ("HIGH", "MEDIUM", "LOW", "INFO")]
    c("findings are shown worst-first",
      [a[1] for a in alerts] == ["HIGH", "LOW"], f"alerts={alerts}")

    many = dict(active)
    many["apwatch"] = {"ok": True, "findings": [
        {"severity": "high", "kind": "open-twin", "ssid": f"N{i}"}
        for i in range(8)]}
    many["deauthwatch"] = {"ok": True, "findings": []}
    rows = panel.overview_rows(many)
    c("more than six findings are capped with a '… more' line",
      sum(1 for row in rows if row[0] == "pair" and row[1] == "HIGH") == 6 and
      any(row[0] == "text" and "more" in row[1] for row in rows),
      f"rows={rows}")

    # the overview surfaces the transmit gate and the fail-closed scope warning
    tx = {"status": {"ok": True},
          "engagement": {"ok": True, "can_transmit": True,
                         "engagement": {"name": "jobA",
                                        "scope": {"allow": {"ssid": ["CorpNet"]}}}},
          "modules": {"ok": True, "modules": []},
          "recon": {"ok": True, "status": {"scanning": False}},
          "apwatch": {"ok": True, "findings": []},
          "deauthwatch": {"ok": True, "findings": []}}
    rtx = panel.overview_rows(tx)
    c("overview shows the transmit gate (may transmit) and no scope warning",
      ("pair", "Transmit", "may transmit", False) in rtx and
      not any(row[0] == "text" and "Allow-list empty" in row[1] for row in rtx),
      f"rtx={rtx}")
    c("overview warns read-only when the allow-list is empty",
      ("pair", "Transmit", "read-only", True) in r and
      any(row[0] == "text" and "Allow-list empty" in row[1] for row in r),
      f"r={r}")

    # --- ap_rows / station_rows (the drill-down views) --------------------
    reach = {"status": {"ok": True},
             "recon": {"ok": True,
                       "access_points": [
                           {"ssid": "CorpNet", "channel": 6, "suite": "wpa2"},
                           {"ssid": None, "channel": 36, "security": "open"}],
                       "stations": [
                           {"mac": "aa:bb:cc:dd:ee:01",
                            "associated": "02:00:00:50:4f:4d"},
                           {"mac": "aa:bb:cc:dd:ee:02",
                            "probes": ["Home", "Cafe"]}]}}
    ar = panel.ap_rows(reach)
    c("ap_rows lists each AP with channel + security (hidden SSID named)",
      ("pair", "CorpNet", "c6 wpa2", False) in ar and
      ("pair", "<hidden>", "c36 open", False) in ar, f"ar={ar}")
    ar_empty = panel.ap_rows({"status": {"ok": True},
                              "recon": {"ok": True, "access_points": []}})
    c("ap_rows on an empty survey titles the screen and says so",
      ("text", "ACCESS POINTS (0)", False) in ar_empty and
      ("text", "No access points seen", True) in ar_empty, f"ar_empty={ar_empty}")
    c("ap_rows on an unreachable core says so",
      panel.ap_rows({"status": {"ok": False, "error": "x"}})[0][1]
      .startswith("pomegranated"))

    sr = panel.station_rows(reach)
    c("station_rows shows association and probe counts",
      ("pair", "aa:bb:cc:dd:ee:01", "-> 50:4f:4d", False) in sr and
      ("pair", "aa:bb:cc:dd:ee:02", "probes 2", False) in sr, f"sr={sr}")
    sr_empty = panel.station_rows({"status": {"ok": True},
                                   "recon": {"ok": True, "stations": []}})
    c("station_rows on an empty survey titles the screen and says so",
      ("text", "STATIONS (0)", False) in sr_empty and
      ("text", "No stations seen", True) in sr_empty, f"sr_empty={sr_empty}")

    # --- modules_rows / toggle_module (the start/stop screen) -------------
    modreply = {"status": {"ok": True},
                "modules": {"ok": True, "modules": [
                    {"name": "recon", "running": True},
                    {"name": "rogue-ap", "running": False}]}}
    mr = panel.modules_rows(modreply, 1, note="rogue-ap: refused")
    c("modules_rows marks the cursor, shows running state and the note",
      ("pair", "  recon", "running", True) in mr and
      ("pair", "> rogue-ap", "stopped", False) in mr and
      ("text", "rogue-ap: refused", False) in mr, f"mr={mr}")

    class _FC:
        def __init__(self, reply):
            self.reply = reply
            self.calls = []

        def call(self, op, **a):
            self.calls.append((op, a))
            return self.reply

    fc = _FC({"ok": True})
    msg = panel.toggle_module(fc, modreply, 1)          # rogue-ap stopped -> start
    c("toggle_module starts a stopped module (module.start name=)",
      fc.calls == [("module.start", {"name": "rogue-ap"})] and
      msg == "started rogue-ap", f"calls={fc.calls} msg={msg}")

    fc2 = _FC({"ok": True})
    msg2 = panel.toggle_module(fc2, modreply, 0)        # recon running -> stop
    c("toggle_module stops a running module (module.stop name=)",
      fc2.calls == [("module.stop", {"name": "recon"})] and
      msg2 == "stopped recon", f"calls={fc2.calls} msg={msg2}")

    fc3 = _FC({"ok": False, "error": "out of scope"})
    c("toggle_module reports a refused start",
      "out of scope" in panel.toggle_module(fc3, modreply, 1))

    # --- capture_rows (the evidence screen) ------------------------------
    caps = {"status": {"ok": True},
            "capture": {"ok": True, "captures": [
                {"kind": "handshake", "essid": "CorpNet",
                 "hash": "abc123def456"}]},
            "portal": {"ok": True, "captures": [
                {"username": "alice", "hash": "deadbeef0000"}]},
            "eviltwin": {"ok": True, "captures": [
                {"username": "bob", "essid": "Corp-EAP", "hash": "feed"}]}}
    cr = panel.capture_rows(caps)
    c("capture_rows aggregates handshakes, portal logins and EAP creds",
      ("pair", "handshake CorpNet", "abc123de", False) in cr and
      ("pair", "login alice", "deadbeef", False) in cr and
      ("pair", "eap bob", "Corp-EAP", False) in cr, f"cr={cr}")
    c("capture_rows groups the evidence under type headers",
      ("text", "Handshakes / PMKIDs", True) in cr and
      ("text", "Portal logins", True) in cr and
      ("text", "EAP credentials", True) in cr, f"cr={cr}")
    cr_empty = panel.capture_rows({"status": {"ok": True}})
    c("capture_rows on nothing titles the screen and says so",
      ("text", "CAPTURES (0)", False) in cr_empty and
      ("text", "No captures yet", True) in cr_empty, f"cr_empty={cr_empty}")

    # --- the screen titles (orientation as Next cycles the five views) ----
    c("each screen is titled with its name and count",
      ("text", "OVERVIEW", False) in panel.overview_rows(active) and
      ("text", "ACCESS POINTS (2)", False) in panel.ap_rows(reach) and
      ("text", "STATIONS (2)", False) in panel.station_rows(reach) and
      ("text", "MODULES (1/2)", False) in panel.modules_rows(modreply, 0) and
      ("text", "CAPTURES (3)", False) in panel.capture_rows(caps),
      "a screen title is missing")

    # --- the inline Client (framing against a fake socket) ----------------
    addr = b"\0pompanel-" + str(os.getpid()).encode()
    box, t = fake_server(addr, {"ok": True, "op": "status", "version": "t"})
    reply = panel.Client(addr, timeout=5).call("status")
    t.join(3)
    sent = json.loads(box.get("req", b"{}").decode())
    c("the client round-trips a request and parses the reply",
      reply.get("ok") is True and reply.get("version") == "t" and
      sent.get("op") == "status", f"reply={reply} sent={sent}")

    bad = panel.Client(b"\0pompanel-nope-" + str(os.getpid()).encode(),
                       timeout=2).call("status")
    c("an unreachable core is a soft {'ok': False} (no raise)",
      bad.get("ok") is False and "error" in bad, f"bad={bad}")

    # --- the FlipCTL frontmatter ------------------------------------------
    text = APP.read_text()
    m = re.search(r"# /// flipctl\n(.*?)\n# ///", text, re.S)
    fm = m.group(1) if m else ""
    name = re.search(r'#\s*name\s*=\s*"([^"]+)"', fm)
    icon = re.search(r'#\s*icon\s*=\s*"data:image/png;base64,([A-Za-z0-9+/=]+)"',
                     fm)
    png_ok = False
    if icon:
        try:
            png_ok = base64.b64decode(icon.group(1)).startswith(b"\x89PNG\r\n")
        except Exception:
            png_ok = False
    c("the flipctl frontmatter has a name and a valid PNG icon",
      bool(m) and bool(name) and name.group(1) == "POMEGRANATE" and png_ok and
      "status = true" in fm, f"fm={fm!r}")

    failed = [n for n, ok, _ in checks if not ok]
    for n, ok, detail in checks:
        print(f"  {'ok ' if ok else 'XX '}{n}"
              + (f"  [{detail}]" if not ok else ""))
    print(f"{'PASS' if not failed else 'FAIL'}: {len(failed)} failed, "
          f"{len(checks)} checks")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
