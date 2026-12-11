# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""pomegranated — the POMEGRANATE core service.

The single owner of the device's interfaces and their roles, the engagement
scope, the firewall zones and the API. It answers one API over two transports —
a Unix socket for local tools, and HTTP bound to the management interface for
remote clients — with a first-run token gating every state-changing call.
Everything else in POMEGRANATE is a client of this service.
"""
import argparse
import hmac
import http.server
import datetime
import json
import os
import secrets
import signal
import socket
import sys
import threading
import time
import urllib.error
import urllib.request

from . import __version__, firewall, interfaces, uplink
from . import authorization as authz
from . import engagement as eng
from . import c2 as c2_mod
from . import campaign as campaign_mod
from . import engagementlog
from . import location as location_mod
from . import module as module_mod
from . import payload as payload_mod
from . import plugins as plugins_mod
from . import pool as pool_mod
from . import report as report_mod
from . import wigle as wigle_mod
from . import apwatch as _apwatch        # noqa: F401 (registers the module)
from . import blescan as _blescan        # noqa: F401 (registers the module)
from . import bridge as _bridge          # noqa: F401 (registers the module)
from . import capture as _capture        # noqa: F401 (registers the module)
from . import clientscan as _clientscan  # noqa: F401 (registers the module)
from . import datawall as _datawall      # noqa: F401 (registers the module)
from . import deauth as _deauth          # noqa: F401 (registers the module)
from . import deauthwatch as _deauthwatch  # noqa: F401 (registers the module)
from . import dhcp as _dhcp              # noqa: F401 (registers the module)
from . import eviltwin as _eviltwin      # noqa: F401 (registers the module)
from . import mana as _mana              # noqa: F401 (registers the module)
from . import manawatch as _manawatch    # noqa: F401 (registers the module)
from . import portal as _portal          # noqa: F401 (registers the module)
from . import recon as _recon            # noqa: F401 (registers the module)
from . import rogueap as _rogueap        # noqa: F401 (registers the module)
from . import tracker as _tracker        # noqa: F401 (registers the module)
from . import wiredrecon as _wiredrecon  # noqa: F401 (registers the module)
from . import roles as roles_mod
from . import webui
from .api import DEFAULT_HTTP_PORT, recv_line, sock_path


class Daemon:
    """the core service: it answers the API, owns the role model"""

    def __init__(self, sock=None, state_dir=roles_mod.DEFAULT_STATE_DIR,
                 http_port=DEFAULT_HTTP_PORT):
        self.sock = sock or sock_path()
        self.state_dir = state_dir
        self.http_port = http_port
        self.started = time.time()
        self._srv = None
        self.token = None
        self.token_path = os.path.join(state_dir, "token")
        self._http = []                 # (ip, server, thread) per mgmt address
        self._http_lock = threading.Lock()
        # serialize state-changing ops: the HTTP transport is threaded
        # (ThreadingHTTPServer) and the socket, campaign, payload and C2 runners
        # all reach handle() on their own threads. Reentrant, because a write op
        # (a campaign/payload step) can re-enter handle() on the same thread.
        self._state_lock = threading.RLock()
        self._fw = {"available": firewall.available(), "applied": False,
                    "zones": {}, "error": None}
        self._up = {"available": uplink.available(), "applied": False,
                    "active": None, "forward": False, "orig_forward": None,
                    "error": None}
        self._plugins = plugins_mod.load(self.state_dir)   # register drop-ins
        self._modules = module_mod.build(self)             # then build all
        self.location = location_mod.Location()
        engagementlog.set_position_provider(self.location.current)
        self._campaign = campaign_mod.Runner(
            execute=lambda step: self.handle(step, authenticated=True),
            report_fn=self._report_model,
            deliver_fn=lambda url: self.handle(
                {"op": "engagement.deliver", "url": url}, authenticated=True),
            log_fn=self.log_event)
        self._payload = payload_mod.Runner(
            execute=lambda step: self.handle(step, authenticated=True),
            log_fn=self.log_event)
        self._c2 = c2_mod.Agent(execute_task=self._c2_task,
                                status_fn=lambda: self.h_status({}),
                                log_fn=self.log_event)

    # --- request handlers: (self, req) -> reply dict -------------------

    def h_ping(self, req):
        return {"ok": True, "pong": True}

    def h_status(self, req):
        return {"ok": True, "version": __version__, "pid": os.getpid(),
                "uptime": round(time.time() - self.started, 3),
                "sock": self.sock, "state_dir": self.state_dir,
                "http": self._http_addrs(), "token_set": bool(self.token),
                "firewall": dict(self._fw),
                "uplink": {"available": self._up["available"],
                           "active": self._up["active"],
                           "forward": self._up["forward"]},
                "position": self.location.current()}

    def h_token(self, req):
        """the API token (a gated op: only an authenticated caller gets it)"""
        return {"ok": True, "token": self.token}

    def h_firewall(self, req):
        """the firewall zones, their status, and the ruleset"""
        zones = firewall.zones_from(self.state_dir)
        return {"ok": True, "available": self._fw["available"],
                "applied": self._fw["applied"], "zones": zones,
                "error": self._fw["error"], "ruleset": firewall.ruleset(zones)}

    def h_uplink(self, req):
        """the uplinks, their preference, and the live routing picture"""
        rep = uplink.report(self.state_dir)
        rep["ok"] = True
        return rep

    def h_location(self, req):
        """the device's current position (modem GNSS or a manual site fix)"""
        return {"ok": True, "position": self.location.current(),
                "gnss": self.location.gnss_available()}

    def h_set_location(self, req):
        """set, or clear, the manual site position (gated)"""
        if req.get("clear"):
            self.location.clear()
            self.log_event(event="location.clear")
            return {"ok": True, "position": self.location.current()}
        try:
            fix = self.location.set_manual(req.get("lat"), req.get("lon"),
                                           req.get("alt"), req.get("label"))
        except (TypeError, ValueError) as ex:
            return {"ok": False, "error": str(ex)}
        self.log_event(event="location.set", lat=fix["lat"], lon=fix["lon"],
                       label=fix["label"])
        return {"ok": True, "position": self.location.current()}

    def h_wigle(self, req):
        """the recon survey as WiGLE CSV (open; the position geotags it)"""
        r = self._modules.get("recon")
        aps = (r.picture().get("access_points") if r else None) or []
        csv = wigle_mod.to_csv(aps, position=self.location.current(),
                               app_release=__version__)
        return {"ok": True, "csv": csv, "count": len(aps)}

    def h_pool(self, req):
        """the probe/SSID pool from recon's stations — what to impersonate (open)"""
        r = self._modules.get("recon")
        sta = (r.picture().get("stations") if r else None) or []
        return {"ok": True, "pool": pool_mod.probe_pool(sta)}

    def h_ble(self, req):
        """the BLE devices seen (open; empty until a live scan on BT hardware)"""
        b = self._modules.get("blescan")
        return {"ok": True, "status": b.status() if b else {},
                "devices": b.devices() if b else []}

    # --- modules (recon is the first) ----------------------------------

    def h_plugins(self, req):
        """the drop-in modules loaded at startup, and any load errors (open)"""
        return {"ok": True, **self._plugins}

    def h_modules(self, req):
        return {"ok": True,
                "modules": [m.describe() for m in self._modules.values()]}

    def _module(self, req):
        m = self._modules.get(req.get("name"))
        if m is None:
            return None, {"ok": False,
                          "error": f"unknown module: {req.get('name')!r}"}
        return m, None

    def h_module_status(self, req):
        m, err = self._module(req)
        return err or {"ok": True, "module": m.describe()}

    def h_module_start(self, req):
        m, err = self._module(req)
        if err:
            return err
        try:
            m.start()
        except module_mod.ModuleError as e:
            return {"ok": False, "error": str(e)}
        return {"ok": True, "module": m.describe()}

    def h_module_stop(self, req):
        m, err = self._module(req)
        if err:
            return err
        m.stop()
        return {"ok": True, "module": m.describe()}

    def h_module_configure(self, req):
        m, err = self._module(req)
        if err:
            return err
        kw = {k: v for k, v in req.items() if k not in ("op", "name")}
        try:
            m.configure(**kw)
        except (module_mod.ModuleError, TypeError, ValueError) as e:
            return {"ok": False, "error": str(e)}
        return {"ok": True, "module": m.describe()}

    def h_recon(self, req):
        r = self._modules.get("recon")
        if r is None:
            return {"ok": False, "error": "recon not available"}
        return {"ok": True, "status": r.status(), **r.picture()}

    def h_wired(self, req):
        r = self._modules.get("wired-recon")
        if r is None:
            return {"ok": False, "error": "wired-recon not available"}
        return {"ok": True, "status": r.status(), **r.picture()}

    def h_bridge(self, req):
        r = self._modules.get("inline-bridge")
        if r is None:
            return {"ok": False, "error": "inline-bridge not available"}
        return {"ok": True, "status": r.status()}

    def recon_picture(self):
        """recon's live picture (access points + stations), or None if recon is
        not built — the data source the blue detectors reason over, as a client
        would read it, so a detector never touches the radio itself."""
        r = self._modules.get("recon")
        return r.picture() if r is not None else None

    def h_capture(self, req):
        cap = self._modules.get("capture")
        if cap is None:
            return {"ok": False, "error": "capture not available"}
        return {"ok": True, "status": cap.status(), "captures": cap.captures()}

    def h_portal(self, req):
        p = self._modules.get("portal")
        if p is None:
            return {"ok": False, "error": "portal not available"}
        return {"ok": True, "status": p.status(), "captures": p.captures()}

    def h_dhcp(self, req):
        d = self._modules.get("dhcp")
        if d is None:
            return {"ok": False, "error": "dhcp not available"}
        return {"ok": True, "status": d.status(), "leases": d.leases()}

    def h_datawall(self, req):
        d = self._modules.get("datawall")
        if d is None:
            return {"ok": False, "error": "datawall not available"}
        try:
            limit = int(req.get("limit", 50))
        except (TypeError, ValueError):
            limit = 50
        return {"ok": True, "status": d.status(), "recent": d.recent(limit)}

    def h_clientscan(self, req):
        s = self._modules.get("clientscan")
        if s is None:
            return {"ok": False, "error": "clientscan not available"}
        return {"ok": True, "status": s.status()}

    def h_tracker(self, req):
        t = self._modules.get("tracker")
        if t is None:
            return {"ok": False, "error": "tracker not available"}
        return {"ok": True, "status": t.status()}

    def h_eviltwin(self, req):
        e = self._modules.get("eviltwin")
        if e is None:
            return {"ok": False, "error": "eviltwin not available"}
        return {"ok": True, "status": e.status(), "captures": e.captures()}

    def h_mana(self, req):
        """the red MANA pool-beacon module: the SSIDs it is beaconing (each from
        its own BSSID), the clients that have associated, and any SSIDs the scope
        refused."""
        m = self._modules.get("mana")
        if m is None:
            return {"ok": False, "error": "mana not available"}
        return {"ok": True, "status": m.status()}

    def h_manawatch(self, req):
        """the blue Karma/MANA-responder detector: its findings over recon's
        current picture (an OUI beaconing a pool of SSIDs), and its alerts."""
        g = self._modules.get("manawatch")
        if g is None:
            return {"ok": False, "error": "manawatch not available"}
        return {"ok": True, "status": g.status(), "findings": g.findings(),
                "alerts": g.alerts()}

    def h_downgrade(self, req):
        """the WPA3 transition-mode downgrade finding, derived from recon's
        picture: the access points that advertise both WPA2-PSK and WPA3-SAE in
        one BSS (transition mode) are downgrade-susceptible."""
        r = self._modules.get("recon")
        if r is None:
            return {"ok": False, "error": "recon not available"}
        aps = r.picture()["access_points"]
        downgradable = [a for a in aps if a.get("transition")]
        return {"ok": True, "access_points": aps,
                "downgradable": downgradable, "count": len(downgradable)}

    def h_apwatch(self, req):
        """the blue evil-twin / rogue-AP detector: its findings over recon's
        current picture, and the alerts it has raised."""
        g = self._modules.get("apwatch")
        if g is None:
            return {"ok": False, "error": "apwatch not available"}
        return {"ok": True, "status": g.status(), "findings": g.findings(),
                "alerts": g.alerts()}

    def h_deauthwatch(self, req):
        """the blue deauth-flood detector: its flood findings over recon's
        current deauth table, and the alerts it has raised."""
        g = self._modules.get("deauthwatch")
        if g is None:
            return {"ok": False, "error": "deauthwatch not available"}
        return {"ok": True, "status": g.status(), "findings": g.findings(),
                "alerts": g.alerts()}

    def h_interfaces(self, req):
        roles = roles_mod.Roles(self.state_dir)
        out = []
        for rec in interfaces.discover():
            rec = dict(rec)
            rec["role"] = roles.of(rec["name"])
            out.append(rec)
        return {"ok": True, "interfaces": out}

    def h_set_role(self, req):
        name, role = req.get("iface"), req.get("role")
        if not name or not role:
            return {"ok": False, "error": "iface and role are required"}
        roles = roles_mod.Roles(self.state_dir)
        was = roles.of(name)
        try:
            roles.set(name, role)
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        now = roles.of(name)
        applied = roles_mod.apply(name, now)
        self._rebuild_firewall()            # zone membership changed
        self._rebuild_uplink()              # uplink set / preference changed
        if roles_mod.MANAGEMENT in (was, now):
            # the set of management addresses changed; move the HTTP listener.
            # Off the request thread, so an HTTP caller never shuts down the
            # very server handling its request.
            threading.Thread(target=self._rebind_http, daemon=True).start()
        return {"ok": True, "iface": name, "role": now, "applied": applied}

    # --- the engagement and its scope ----------------------------------

    def _store(self):
        return eng.Store(self.state_dir)

    # --- the transmit gate, for a transmitting module ------------------

    def authorize_transmit(self, kind, value, module=None):
        """decide — at the core, once — whether @module may transmit against
        @value (an SSID, BSSID, …). It must have an engagement that may transmit
        and @value must be in scope; the decision is logged. Returns (ok, why).
        A transmitting module calls this before it touches the air, so a bug in
        a module cannot put a transmission out of scope."""
        e = self._store().active()
        if e is None:
            return False, "no active engagement"
        ok, why = e.can_transmit()
        if not ok:
            return False, why
        in_scope, why = e.in_scope(kind, value)
        if not in_scope:
            return False, f"{kind} {value!r} is out of scope ({why})"
        e.log({"event": "transmit.authorized", "module": module,
               "kind": kind, "value": value})
        return True, "in scope, may transmit"

    def log_event(self, **fields):
        """append @fields to the active engagement's log, if one is open"""
        e = self._store().active()
        if e is not None:
            e.log(fields)

    def h_engagement(self, req):
        e = self._store().active()
        if e is None:
            return {"ok": True, "engagement": None}
        ok, why = e.can_transmit()
        return {"ok": True, "engagement": e.to_dict(),
                "can_transmit": ok, "reason": why}

    def h_engagement_open(self, req):
        try:
            e = self._store().open(
                req.get("name"), req.get("operator", ""),
                req.get("client", ""), req.get("authorization", ""),
                req.get("ends"))
        except ValueError as ex:
            return {"ok": False, "error": str(ex)}
        return {"ok": True, "engagement": e.to_dict()}

    def h_engagement_close(self, req):
        e = self._store().close()
        return {"ok": True, "closed": e.id if e else None}

    def h_engagement_terms(self, req):
        """the authorization terms to affirm (open — viewing is not acting)"""
        return {"ok": True, "terms": authz.TERMS,
                "terms_version": authz.TERMS_VERSION}

    def h_engagement_affirm(self, req):
        """record the operator's affirmation of authorization on the active
        engagement (gated). Evidence, not a gate — requires an explicit accept."""
        if req.get("accept") is not True:
            return {"ok": False, "accept_required": True, "terms": authz.TERMS,
                    "terms_version": authz.TERMS_VERSION,
                    "error": "affirmation needs accept=true"}
        e = self._store().active()
        if e is None:
            return {"ok": False, "error": "no active engagement"}
        rec = e.affirm(authz.affirmation(req.get("operator") or e.operator))
        return {"ok": True, "affirmation": rec, "engagement": e.to_dict()}

    def h_engagement_setup(self, req):
        """first run, in one step (gated): affirm the terms and open a scoped
        engagement. Opens it, seeds any allow/deny scope, then records the
        affirmation. Requires an explicit accept; without it, returns the terms."""
        if req.get("accept") is not True:
            return {"ok": False, "accept_required": True, "terms": authz.TERMS,
                    "terms_version": authz.TERMS_VERSION,
                    "error": "setup needs accept=true to affirm the terms"}
        try:
            e = self._store().open(
                req.get("name"), req.get("operator", ""),
                req.get("client", ""), req.get("authorization", ""),
                req.get("ends"))
        except ValueError as ex:
            return {"ok": False, "error": str(ex)}
        seeded = 0
        for lst in ("allow", "deny"):               # each a list of {kind,value}
            for entry in (req.get(lst) or []):
                try:
                    e.scope.add(lst, entry.get("kind"), entry.get("value"))
                except (ValueError, AttributeError) as ex:
                    return {"ok": False, "error": f"scope {lst}: {ex}",
                            "engagement": e.to_dict()}
                e.log({"event": "scope.add", "list": lst,
                       "kind": entry.get("kind"), "value": entry.get("value")})
                seeded += 1
        if seeded:
            e.save()
        rec = e.affirm(authz.affirmation(req.get("operator") or e.operator))
        ok, why = e.can_transmit()
        return {"ok": True, "engagement": e.to_dict(), "affirmation": rec,
                "can_transmit": ok, "reason": why}

    def h_engagement_log(self, req):
        e = self._store().active()
        if e is None:
            return {"ok": False, "error": "no active engagement"}
        return {"ok": True, "log": engagementlog.read(e.log_path,
                                                       req.get("limit"))}

    def _report_model(self):
        """the structured report for the active engagement, or None if none"""
        e = self._store().active()
        if e is None:
            return None
        cap = self._modules.get("capture")
        portal = self._modules.get("portal")
        evil = self._modules.get("eviltwin")
        captures = {
            "handshakes": cap.captures() if cap else [],
            "portal": portal.captures() if portal else [],
            "eap": evil.captures() if evil else [],
        }
        ok, _ = e.can_transmit()
        eng_dict = e.to_dict()
        eng_dict["can_transmit"] = ok
        generated = datetime.datetime.now(datetime.timezone.utc).isoformat()
        return report_mod.build(eng_dict, engagementlog.read(e.log_path),
                                captures, version=__version__,
                                generated=generated,
                                location=self.location.current())

    def h_engagement_report(self, req):
        model = self._report_model()
        if model is None:
            return {"ok": False, "error": "no active engagement"}
        return {"ok": True, "report": model,
                "markdown": report_mod.to_markdown(model)}

    def h_engagement_deliver(self, req):
        """POST the engagement report to a URL (gated — it sends the report
        off-device to the operator's own collector / SIEM / C2)."""
        model = self._report_model()
        if model is None:
            return {"ok": False, "error": "no active engagement"}
        url = str(req.get("url") or "")
        if not url.lower().startswith(("http://", "https://")):
            return {"ok": False, "error": "a http(s) url is required"}
        if (req.get("format") or "markdown").lower() == "json":
            body, ctype = json.dumps(model).encode(), "application/json"
        else:
            body = report_mod.to_markdown(model).encode()
            ctype = "text/markdown; charset=utf-8"
        headers = {"Content-Type": ctype,
                   "User-Agent": f"pomegranate/{__version__}"}
        extra = req.get("header")
        if extra and ":" in str(extra):
            k, v = str(extra).split(":", 1)
            headers[k.strip()] = v.strip()
        rq = urllib.request.Request(url, data=body, headers=headers,
                                    method="POST")
        try:
            with urllib.request.urlopen(rq, timeout=15) as resp:
                status = getattr(resp, "status", None) or resp.getcode()
        except urllib.error.HTTPError as ex:
            status = ex.code
        except Exception as ex:
            self.log_event(event="report.deliver", url=url, ok=False,
                           error=str(ex))
            return {"ok": False, "error": f"delivery failed: {ex}"}
        ok = 200 <= status < 300
        self.log_event(event="report.deliver", url=url, status=status,
                       bytes=len(body))
        return {"ok": ok, "status": status, "bytes": len(body),
                "error": None if ok else f"collector returned HTTP {status}"}

    def h_campaigns(self, req):
        """the campaign catalogue and the current run state (open)"""
        return {"ok": True, "templates": campaign_mod.templates(),
                "status": self._campaign.status()}

    def h_campaign_start(self, req):
        """start a templated campaign (gated; needs an active engagement)"""
        if self._store().active() is None:
            return {"ok": False, "error": "no active engagement"}
        try:
            p = self._campaign.start(req.get("name"), req.get("duration"),
                                     req.get("deliver"))
        except ValueError as ex:
            return {"ok": False, "error": str(ex)}
        return {"ok": True, "campaign": p["name"],
                "status": self._campaign.status()}

    def h_campaign_stop(self, req):
        """end the running campaign's dwell early (gated)"""
        stopped = self._campaign.stop()
        return {"ok": True, "stopped": stopped,
                "status": self._campaign.status()}

    def h_payloads(self, req):
        """the on-device payloads and the run state (open)"""
        return {"ok": True, "payloads": payload_mod.available(self.state_dir),
                "status": self._payload.status()}

    def h_payload_run(self, req):
        """run a payload by name (from the payloads dir) or inline text (gated).
        Each step is dispatched authenticated, but still passes the core's gates."""
        text, name = req.get("text"), req.get("name")
        if text is None:
            if not name:
                return {"ok": False, "error": "a payload name or text is required"}
            try:
                text = payload_mod.load(self.state_dir, name)
            except OSError:
                return {"ok": False, "error": f"no such payload: {name!r}"}
        try:
            steps = payload_mod.parse(text)
        except payload_mod.PayloadError as ex:
            return {"ok": False, "error": str(ex)}
        try:
            self._payload.run(name or "inline", steps)
        except ValueError as ex:
            return {"ok": False, "error": str(ex)}
        return {"ok": True, "payload": name or "inline", "steps": len(steps),
                "status": self._payload.status()}

    def h_payload_stop(self, req):
        """stop the running payload (gated)"""
        return {"ok": True, "stopped": self._payload.stop(),
                "status": self._payload.status()}

    def _c2_task(self, task):
        """run one bounded C2 task through the gated API — the scope and transmit
        gates still apply, so a C2 can only trigger what the operator pre-loaded."""
        t = task.get("task")
        if t == "campaign":
            return self.handle({"op": "campaign.start", "name": task.get("name"),
                                "deliver": task.get("deliver")},
                               authenticated=True)
        if t == "payload":
            return self.handle({"op": "payload.run", "name": task.get("name")},
                               authenticated=True)
        if t == "report":
            return self.handle({"op": "engagement.deliver",
                                "url": task.get("url")}, authenticated=True)
        if t == "stop":
            self._campaign.stop()
            self._payload.stop()
            return {"ok": True}
        return {"ok": False, "error": f"unknown task {t!r}"}

    def h_c2(self, req):
        """the C2 enrolment and check-in state (open; the secret is never shown)"""
        return {"ok": True, **self._c2.status()}

    def h_c2_enroll(self, req):
        """enrol with a self-hosted C2 (gated)"""
        try:
            self._c2.enroll(req.get("url"), req.get("device"),
                            req.get("secret"), req.get("interval", 60))
        except (ValueError, TypeError) as ex:
            return {"ok": False, "error": str(ex)}
        return {"ok": True, "status": self._c2.status()}

    def h_c2_unenroll(self, req):
        """stop checking in to the C2 (gated)"""
        self._c2.unenroll()
        return {"ok": True, "status": self._c2.status()}

    def _scope_edit(self, req, op):
        e = self._store().active()
        if e is None:
            return {"ok": False, "error": "no active engagement"}
        lst, kind, value = req.get("list"), req.get("kind"), req.get("value")
        try:
            getattr(e.scope, op)(lst, kind, value)
        except ValueError as ex:
            return {"ok": False, "error": str(ex)}
        e.save()
        e.log({"event": f"scope.{op}", "list": lst, "kind": kind,
               "value": value})
        return {"ok": True, "scope": e.scope.to_dict()}

    def h_scope_add(self, req):
        return self._scope_edit(req, "add")

    def h_scope_remove(self, req):
        return self._scope_edit(req, "remove")

    def h_scope_check(self, req):
        e = self._store().active()
        if e is None:
            return {"ok": False, "error": "no active engagement"}
        in_scope, why = e.in_scope(req.get("kind"), req.get("value"))
        return {"ok": True, "in_scope": in_scope, "reason": why}

    HANDLERS = {
        "ping": h_ping,
        "status": h_status,
        "token": h_token,
        "firewall": h_firewall,
        "uplink": h_uplink,
        "location": h_location,
        "set-location": h_set_location,
        "wigle": h_wigle,
        "pool": h_pool,
        "ble": h_ble,
        "plugins": h_plugins,
        "modules": h_modules,
        "module.status": h_module_status,
        "module.start": h_module_start,
        "module.stop": h_module_stop,
        "module.configure": h_module_configure,
        "recon": h_recon,
        "wired": h_wired,
        "bridge": h_bridge,
        "capture": h_capture,
        "portal": h_portal,
        "dhcp": h_dhcp,
        "datawall": h_datawall,
        "clientscan": h_clientscan,
        "tracker": h_tracker,
        "eviltwin": h_eviltwin,
        "mana": h_mana,
        "manawatch": h_manawatch,
        "downgrade": h_downgrade,
        "apwatch": h_apwatch,
        "deauthwatch": h_deauthwatch,
        "interfaces": h_interfaces,
        "set-role": h_set_role,
        "engagement": h_engagement,
        "engagement.open": h_engagement_open,
        "engagement.close": h_engagement_close,
        "engagement.terms": h_engagement_terms,
        "engagement.affirm": h_engagement_affirm,
        "engagement.setup": h_engagement_setup,
        "engagement.log": h_engagement_log,
        "engagement.report": h_engagement_report,
        "engagement.deliver": h_engagement_deliver,
        "campaigns": h_campaigns,
        "campaign.start": h_campaign_start,
        "campaign.stop": h_campaign_stop,
        "payloads": h_payloads,
        "payload.run": h_payload_run,
        "payload.stop": h_payload_stop,
        "c2": h_c2,
        "c2.enroll": h_c2_enroll,
        "c2.unenroll": h_c2_unenroll,
        "scope.add": h_scope_add,
        "scope.remove": h_scope_remove,
        "scope.check": h_scope_check,
    }

    # Ops that need no authentication: read-only and non-secret. Everything
    # else — role and engagement changes, and the token itself — is gated, so
    # a new op is closed to unauthenticated callers until it is listed here.
    OPEN_OPS = frozenset({"ping", "status", "firewall", "uplink", "location",
                          "wigle", "pool", "ble", "plugins", "interfaces",
                          "modules", "module.status", "recon", "wired", "bridge",
                          "capture",
                          "portal", "dhcp", "datawall", "clientscan", "tracker",
                          "eviltwin", "mana", "manawatch", "downgrade", "apwatch",
                          "deauthwatch", "engagement", "engagement.log",
                          "engagement.report", "engagement.terms",
                          "campaigns", "payloads", "c2", "scope.check"})

    def handle(self, req, authenticated=False):
        """dispatch one request. @authenticated is true for a Unix-socket peer
        (trusted by the socket's permissions) and for an HTTP caller bearing
        the token; a gated op from anyone else is refused.

        A state-changing op runs under ``_state_lock`` so the concurrent callers
        (threaded HTTP, the socket loop, the campaign/payload/C2 runners) cannot
        race: without it two ``module.start`` both pass the module's
        ``running()`` check and double-start it (two monitor vifs on one radio),
        and a start racing a stop leaves a radio half-configured. The open
        (read-only) ops skip the lock, so the UIs' polling never waits behind a
        write."""
        op = req.get("op")
        fn = self.HANDLERS.get(op)
        if fn is None:
            return {"ok": False, "error": f"unknown op: {op!r}"}
        changes_state = op not in self.OPEN_OPS
        if changes_state and not authenticated:
            return {"ok": False, "auth": True,
                    "error": "authentication required: this call changes state"}
        try:
            if changes_state:
                with self._state_lock:
                    return fn(self, req)
            return fn(self, req)
        except Exception as e:                      # never crash on a request
            return {"ok": False, "error": f"{type(e).__name__}: {e}"}

    # --- serving -------------------------------------------------------

    def serve(self):
        parent = os.path.dirname(self.sock)
        if parent:
            os.makedirs(parent, exist_ok=True)
        try:
            os.unlink(self.sock)                    # a stale socket
        except OSError:
            pass
        srv = socket.socket(socket.AF_UNIX)
        srv.bind(self.sock)
        os.chmod(self.sock, 0o660)
        srv.listen(16)
        self._srv = srv
        self._install_signals()
        self._ensure_token()
        self._rebuild_firewall()
        self._rebuild_uplink()
        self._rebind_http()
        self.location.start_gnss()          # poll the serial GNSS in the background
        sys.stderr.write(f"pomegranated {__version__} listening on "
                         f"{self.sock}\n")
        sys.stderr.flush()
        while self._srv is not None:
            try:
                conn, _ = srv.accept()
            except OSError:
                break                               # a signal closed it
            self._serve_one(conn)
        self._cleanup()

    def _serve_one(self, conn):
        try:
            conn.settimeout(30)
            line = recv_line(conn)
            if not line.strip():
                return
            try:
                req = json.loads(line.decode())
                if not isinstance(req, dict):
                    raise ValueError("request must be a JSON object")
            except ValueError as e:
                resp = {"ok": False, "error": f"bad request: {e}"}
            else:
                resp = self.handle(req, authenticated=True)
            conn.sendall((json.dumps(resp) + "\n").encode())
        except OSError:
            pass
        finally:
            conn.close()

    def _install_signals(self):
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, self._on_signal)

    def _on_signal(self, *_):
        srv, self._srv = self._srv, None
        if srv is not None:
            try:
                srv.close()
            except OSError:
                pass

    def _cleanup(self):
        self.location.stop_gnss()               # stop the background GNSS poller
        for m in self._modules.values():        # stop work, hand radios back
            try:
                if m.running():
                    m.stop()
            except Exception:
                pass
        self._stop_http()
        if self._fw["available"]:
            firewall.flush()                # leave no stale rules behind
        if self._up["available"] and self._up["orig_forward"] is not None:
            uplink.set_forward(self._up["orig_forward"] == "1")   # restore
        try:
            os.unlink(self.sock)
        except OSError:
            pass

    # --- the firewall zones, rebuilt when a role changes ---------------

    def _rebuild_firewall(self):
        """put each interface in its zone and apply the nftables policy"""
        zones = firewall.zones_from(self.state_dir)
        self._fw["zones"] = zones
        if not self._fw["available"]:
            self._fw["applied"] = False
            self._fw["error"] = "nft not found"
            return
        res = firewall.apply(firewall.ruleset(zones))
        self._fw["applied"] = res["ok"]
        self._fw["error"] = res["error"]
        if not res["ok"]:
            sys.stderr.write(f"pomegranated: firewall apply failed: "
                             f"{res['error']}\n")
            sys.stderr.flush()

    # --- the uplink path, rebuilt when a role changes ------------------

    def _rebuild_uplink(self):
        """turn on the forwarding path for a rogue AP's clients: IP forwarding
        while a live uplink exists, and a default-route metric per uplink so the
        preferred live one carries the traffic and the kernel fails over by
        itself. The original ip_forward is saved on first use and restored on a
        clean stop."""
        ranked = uplink.uplinks(self.state_dir)
        p = uplink.plan(ranked)
        self._up["active"] = p["active"]
        if not self._up["available"]:
            self._up["error"] = "ip not found"
            return
        if self._up["orig_forward"] is None:
            self._up["orig_forward"] = uplink.read_forward()
        uplink.set_forward(p["forward"])
        self._up["forward"] = p["forward"]
        uplink.apply_metrics(ranked)
        self._up["applied"] = True

    # --- the token, minted at first run --------------------------------

    def _ensure_token(self):
        """load the API token, minting it on first run (0600, operator-only)"""
        try:
            with open(self.token_path) as f:
                tok = f.read().strip()
            if tok:
                self.token = tok
                return
        except OSError:
            pass
        os.makedirs(self.state_dir, exist_ok=True)
        tok = secrets.token_urlsafe(32)
        tmp = self.token_path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(tok + "\n")
        os.replace(tmp, self.token_path)            # atomic
        self.token = tok

    # --- the HTTP transport, bound to the management interface ---------

    def _mgmt_addrs(self):
        """the IPv4 addresses of every interface whose role is management"""
        roles = roles_mod.Roles(self.state_dir)
        out = []
        for rec in interfaces.discover():
            if roles.of(rec["name"]) != roles_mod.MANAGEMENT:
                continue
            for cidr in rec.get("addrs", []):
                ip = cidr.split("/", 1)[0]
                if ":" in ip or ip.startswith(("127.", "169.254.")):
                    continue                        # IPv6 / link-local: later
                out.append(ip)
        return out

    def _http_addrs(self):
        return [f"{ip}:{self.http_port}" for (ip, _, _) in self._http]

    def _rebind_http(self):
        """(re)bind the HTTP listener to the current management addresses, so
        the API is reachable over HTTP on management only — and nowhere else."""
        with self._http_lock:
            self._stop_http()
            for ip in self._mgmt_addrs():
                try:
                    srv = _HTTPServer((ip, self.http_port), _Handler)
                except OSError as e:
                    sys.stderr.write(f"pomegranated: HTTP bind {ip}:"
                                     f"{self.http_port} failed: {e}\n")
                    continue
                srv.core = self
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                self._http.append((ip, srv, t))
            where = ", ".join(self._http_addrs()) or "(no management address)"
            sys.stderr.write(f"pomegranated: HTTP on {where}\n")
            sys.stderr.flush()

    def _stop_http(self):
        for (_, srv, _) in self._http:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        self._http = []


class _HTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    core = None                                      # the Daemon, set on bind


class _Handler(http.server.BaseHTTPRequestHandler):
    """the HTTP transport: ``POST /api`` carries the same request as the socket,
    with the token (``Authorization: Bearer``) for a state-changing call."""

    server_version = "pomegranated/" + __version__

    def _send(self, code, obj):
        body = (json.dumps(obj) + "\n").encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authenticated(self):
        tok = self.server.core.token
        if not tok:
            return False
        hdr = self.headers.get("Authorization", "")
        if hdr.startswith("Bearer "):
            return hmac.compare_digest(hdr[len("Bearer "):].strip(), tok)
        return False

    def do_GET(self):
        if self.path in ("/", "/ui", "/index.html"):
            self._serve_ui()
        elif self.path == "/health":
            self._send(200, {"ok": True, "service": "pomegranated",
                             "version": __version__})
        else:
            self._send(404, {"ok": False, "error": "not found"})

    def _serve_ui(self):
        """serve the web UI page (the second client, served by the core)"""
        try:
            body = webui.page_bytes()
        except OSError as e:
            self._send(500, {"ok": False, "error": f"web UI unavailable: {e}"})
            return
        self.send_response(200)
        self.send_header("Content-Type", webui.CONTENT_TYPE)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != "/api":
            self._send(404, {"ok": False, "error": "not found"})
            return
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if n <= 0 or n > (1 << 20):
            self._send(400, {"ok": False, "error": "missing or oversized body"})
            return
        try:
            req = json.loads(self.rfile.read(n).decode())
            if not isinstance(req, dict):
                raise ValueError("request must be a JSON object")
        except ValueError as e:
            self._send(400, {"ok": False, "error": f"bad request: {e}"})
            return
        self._send(200, self.server.core.handle(
            req, authenticated=self._authenticated()))

    def log_message(self, *a):
        pass                                         # no per-request logging


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="pomegranated", description="POMEGRANATE core service")
    ap.add_argument("--sock", default=sock_path(),
                    help="API Unix socket path")
    ap.add_argument("--state-dir", default=roles_mod.DEFAULT_STATE_DIR,
                    help="where role assignments persist")
    ap.add_argument("--http-port", type=int, default=DEFAULT_HTTP_PORT,
                    help="port for the HTTP transport on management addresses")
    ap.add_argument("--version", action="version",
                    version=f"pomegranated {__version__}")
    args = ap.parse_args(argv)
    Daemon(sock=args.sock, state_dir=args.state_dir,
           http_port=args.http_port).serve()
    return 0
