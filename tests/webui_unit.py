#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the web UI page and its serving (no emulator).

    tests/webui_unit.py

The web UI is the second client of the core, served by the core itself over its
HTTP transport. These checks cover: the core serves the page from ``GET /`` with
the right content type; the page is self-contained (no external resource fetches,
for an offline device) and references the API and the read-only ops it polls; the
read-only page never embeds the first-run token; ``GET /health`` is still JSON;
the whole read-only data path the page reads answers over HTTP with no token;
and the token-gated write paths the page drives — start/stop a module, the scope
editor (scope.add / scope.remove) and the portal page editor (module.configure) —
are refused without the token and round-trip with it; and the engagement.report op
(open) builds a Markdown client report from the log. Standard library only; well
under a second.
"""
import http.client
import pathlib
import re
import sys
import tempfile
import threading

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import daemon as dmod               # noqa: E402
from pomegranate import webui                        # noqa: E402
from pomegranate.api import HTTPClient               # noqa: E402

# the read-only ops the page polls (must match webui.html's OPS)
OPS = ["status", "engagement", "modules", "campaigns", "recon", "apwatch",
       "deauthwatch", "capture", "portal", "datawall", "clientscan", "tracker",
       "eviltwin"]


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


def main():
    c = Checks()

    # 1. the page loads from the package and looks like an HTML document
    page = webui.page_bytes().decode()
    c("page_bytes() returns a self-contained HTML document",
      page.lstrip().lower().startswith("<!doctype html") and len(page) > 2000,
      f"len={len(page)}")

    # 2. it is self-contained: no external script/style/resource fetches
    #    (the device is offline; only inline code and data: URIs are allowed)
    external = any(s in page for s in ('src="http', "src='http",
                                       'href="http', "href='http",
                                       "//cdn", "googleapis", "unpkg",
                                       "jsdelivr", "cloudflare"))
    c("the page fetches no external resources", not external)

    # 3. it references the API and every read-only op it polls
    refs_api = "/api" in page
    missing = [op for op in OPS if f'"{op}"' not in page]
    c("the page targets POST /api and names every op it reads",
      refs_api and not missing, f"api={refs_api} missing={missing}")

    # 3b. the module controls and the per-tab token-entry UX are present
    ctrl = all(s in page for s in ("controlModule", '"module.start"',
               '"module.stop"', "pom_token", 'id="unlock"', 'id="token-input"',
               "Authorization"))
    c("the page carries the module controls and the token-entry UX", ctrl)

    # 3d. the scope editor is present: it reads the scope from the engagement
    #     reply it already polls and writes via the gated scope.add/scope.remove
    scope_ui = all(s in page for s in ("renderScope", '"scope.add"',
                   '"scope.remove"', 'id="scope-add"', 'id="scope-value"',
                   'id="scope-list"', 'id="scope-kind"'))
    c("the page carries the scope editor (reads engagement, writes scope.add/remove)",
      scope_ui)

    # 3e. the portal page editor is present: it reads the portal status and
    #     saves the title/message through the gated module.configure
    portal_ui = all(s in page for s in ("renderPortal", '"module.configure"',
                    'id="portal-title"', 'id="portal-message"',
                    'id="portal-save"', 'id="pv-title"'))
    c("the page carries the portal page editor (reads portal, writes module.configure)",
      portal_ui)

    # 3f. the report action is present: it fetches engagement.report and offers
    #     the returned Markdown as a download
    report_ui = all(s in page for s in ("renderReport", '"engagement.report"',
                    'id="report-generate"', 'id="report-download"',
                    'id="report-pre"'))
    c("the page carries the report action (fetches engagement.report, downloads .md)",
      report_ui)

    # 3g. the WiGLE export is present: it fetches the open wigle op and downloads
    wigle_ui = all(s in page for s in ("wigleDownload", '"wigle"', 'id="wigle-dl"'))
    c("the page carries the WiGLE export (fetches wigle, downloads .csv)", wigle_ui)

    # 3h. the report-deliver control (gated POST of the report to a URL)
    deliver_ui = all(s in page for s in ("deliverReport", '"engagement.deliver"',
                     'id="deliver-url"', 'id="deliver-btn"'))
    c("the page carries the report-deliver control (POST to a collector)", deliver_ui)

    # 3i. the campaigns control (templated runs through campaign.start/stop)
    campaign_ui = all(s in page for s in ("renderCampaigns", '"campaign.start"',
                      '"campaign.stop"', 'id="campaign-name"', 'id="campaign-start"'))
    c("the page carries the campaigns control (templated runs, gated)", campaign_ui)

    # 3j. the data wall view is present: it polls the open datawall op and
    #     renders the live cleartext stream
    datawall_ui = all(s in page for s in ("renderDataWall", '"datawall"',
                      'id="datawall"', 'id="datawall-cards"',
                      'data-view="datawall"'))
    c("the page carries the data wall view (polls datawall, renders the stream)",
      datawall_ui)

    # 3l. the client scan view: polls clientscan, and drives a gated scan via
    #     module.configure + module.start
    clientscan_ui = all(s in page for s in ("renderClientScan", '"clientscan"',
                        "startClientScan", 'id="clientscan-targets"',
                        'id="clientscan-start"', 'data-view="clientscan"'))
    c("the page carries the client scan view (gated module.configure/start)",
      clientscan_ui)

    # 3m. the signal tracker view: polls tracker, drives a gated track, and
    #     draws the RSSI meter / sparkline
    tracker_ui = all(s in page for s in ("renderTracker", '"tracker"',
                     "startTracker", 'id="tracker-target"', 'id="trk-fill"',
                     'data-view="tracker"'))
    c("the page carries the signal tracker view (gated track, RSSI meter)",
      tracker_ui)

    # 3c. every element id the script looks up exists in the markup (catches a
    #     script/DOM drift -- e.g. a renamed header element -- with no browser)
    looked_up = set(re.findall(r'getElementById\(["\']([^"\']+)["\']\)', page))
    declared = set(re.findall(r'\bid=["\']([^"\']+)["\']', page))
    orphans = sorted(looked_up - declared)
    c("every getElementById target exists in the page", not orphans,
      f"missing ids: {orphans}")

    # 3k. every sidebar view is fully wired: a nav-item's data-view must have a
    #     matching #view-<name> section AND a VIEW_TITLE entry, or showView()
    #     silently falls back to the dashboard (a dead nav link).
    nav_views = set(re.findall(r'nav-item"[^>]*data-view="([^"]+)"', page))
    view_sections = set(re.findall(r'class="view[^"]*"[^>]*data-view="([^"]+)"',
                                   page))
    title_block = re.search(r"const VIEW_TITLE = \{(.*?)\};", page, re.S)
    titled = set(re.findall(r'(\w+)\s*:', title_block.group(1))) \
        if title_block else set()
    missing_sec = sorted(nav_views - view_sections)
    missing_title = sorted(nav_views - titled)
    c("every sidebar nav view has a matching section and a VIEW_TITLE entry",
      "datawall" in nav_views and not missing_sec and not missing_title,
      f"no section: {missing_sec}; no title: {missing_title}")

    with tempfile.TemporaryDirectory() as tmp:
        sock = str(pathlib.Path(tmp) / "api.sock")
        d = dmod.Daemon(sock=sock, state_dir=tmp)
        d._ensure_token()
        tok = d.token

        # 4. the read-only page never embeds the first-run token
        c("the served page does not embed the token (read-only client)",
          tok and tok not in page, "token present in page!" if tok in page else "")

        srv = dmod._HTTPServer(("127.0.0.1", 0), dmod._Handler)
        srv.core = d
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            # 5. GET / serves the page as HTML
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/")
            resp = conn.getresponse()
            ctype = resp.getheader("Content-Type") or ""
            served = resp.read().decode()
            conn.close()
            c("GET / serves the web UI page as text/html",
              resp.status == 200 and ctype.startswith("text/html")
              and "POMEGRANATE" in served and 'id="cards"' in served,
              f"status={resp.status} ctype={ctype!r}")

            # 6. GET /health is still the JSON probe
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/health")
            h = conn.getresponse()
            hbody = h.read().decode()
            conn.close()
            c("GET /health stays a JSON health probe",
              h.status == 200 and '"ok": true' in hbody
              and '"service"' in hbody, f"status={h.status} body={hbody!r}")

            # 7. every read-only op the page polls answers over HTTP with no token
            replies = {op: HTTPClient("127.0.0.1", port).call(op) for op in OPS}
            all_ok = all(replies[op].get("ok") is True for op in OPS)
            bad = [op for op in OPS if replies[op].get("ok") is not True]
            c("the page's whole read-only data path answers over HTTP, no token",
              all_ok, f"not ok: {bad}")

            # 8. the shapes the renderers consume are present
            mods = {m.get("name") for m in replies["modules"].get("modules", [])}
            rec = replies["recon"]
            c("modules/recon/status carry the fields the page renders",
              {"recon", "apwatch", "deauthwatch", "capture"} <= mods
              and "access_points" in rec and "stations" in rec
              and replies["status"].get("version")
              and replies["engagement"].get("engagement") is None,
              f"mods={sorted(mods)} rec_keys={sorted(rec)[:4]}")

            # 9. the gated start/stop write path the browser uses, over HTTP:
            #    refused without the token, round-trips with it, and a second
            #    (read-only) client sees the state change. apwatch owns no radio.
            no_tok = HTTPClient("127.0.0.1", port).call("module.start",
                                                        name="apwatch")
            started = HTTPClient("127.0.0.1", port, token=tok).call(
                "module.start", name="apwatch")
            seen = HTTPClient("127.0.0.1", port).call("module.status",
                                                      name="apwatch")
            stopped = HTTPClient("127.0.0.1", port, token=tok).call(
                "module.stop", name="apwatch")
            c("module.start/stop is token-gated over HTTP and round-trips",
              no_tok.get("ok") is False and no_tok.get("auth") is True
              and started.get("ok") is True
              and (started.get("module") or {}).get("running") is True
              and (seen.get("module") or {}).get("running") is True
              and stopped.get("ok") is True
              and (stopped.get("module") or {}).get("running") is False,
              f"no_tok={no_tok.get('auth')} start={started.get('ok')} "
              f"stop={stopped.get('ok')}")

            # 10. the gated scope-editor path, over HTTP: refused without the
            #     token, round-trips with it, shows up on the open read path the
            #     page uses, and the core's scope decision reflects it. Needs an
            #     active engagement, opened with the token as the operator would.
            opened = HTTPClient("127.0.0.1", port, token=tok).call(
                "engagement.open", name="webui-scope", authorization="SOW-WEBUI")
            s_no_tok = HTTPClient("127.0.0.1", port).call(
                "scope.add", list="allow", kind="ssid", value="Corp-*")
            s_added = HTTPClient("127.0.0.1", port, token=tok).call(
                "scope.add", list="allow", kind="ssid", value="Corp-*")
            eng = HTTPClient("127.0.0.1", port).call("engagement")   # open read
            allowed = (((eng.get("engagement") or {}).get("scope") or {})
                       .get("allow", {}).get("ssid", []))
            checked = HTTPClient("127.0.0.1", port).call(
                "scope.check", kind="ssid", value="Corp-Guest")
            s_removed = HTTPClient("127.0.0.1", port, token=tok).call(
                "scope.remove", list="allow", kind="ssid", value="Corp-*")
            eng2 = HTTPClient("127.0.0.1", port).call("engagement")
            gone = "Corp-*" not in (((eng2.get("engagement") or {})
                    .get("scope") or {}).get("allow", {}).get("ssid", []))
            c("scope.add/remove is token-gated over HTTP, round-trips, and the "
              "open read path and scope.check reflect it",
              opened.get("ok") is True
              and s_no_tok.get("ok") is False and s_no_tok.get("auth") is True
              and s_added.get("ok") is True and "Corp-*" in allowed
              and checked.get("in_scope") is True
              and s_removed.get("ok") is True and gone,
              f"opened={opened.get('ok')} no_tok_auth={s_no_tok.get('auth')} "
              f"added={s_added.get('ok')} allowed={allowed} "
              f"checked={checked.get('in_scope')} gone={gone}")

            # 11. the portal-editor write path, over HTTP: module.configure is
            #     refused without the token, saves the title/message with it, and
            #     the open `portal` op (no token) then reflects the new page text.
            p_no_tok = HTTPClient("127.0.0.1", port).call(
                "module.configure", name="portal", title="Acme Guest Wi-Fi")
            p_saved = HTTPClient("127.0.0.1", port, token=tok).call(
                "module.configure", name="portal", title="Acme Guest Wi-Fi",
                message="Sign in with your Acme ID to get online.")
            p_st = (HTTPClient("127.0.0.1", port).call("portal").get("status")
                    or {})
            c("module.configure (portal page) is token-gated over HTTP and the "
              "open portal op reflects the saved title/message",
              p_no_tok.get("ok") is False and p_no_tok.get("auth") is True
              and p_saved.get("ok") is True
              and p_st.get("title") == "Acme Guest Wi-Fi"
              and p_st.get("message") == "Sign in with your Acme ID to get online.",
              f"no_tok_auth={p_no_tok.get('auth')} saved={p_saved.get('ok')} "
              f"title={p_st.get('title')!r} msg={p_st.get('message')!r}")

            # 12. the engagement report op (open, no token) assembles the
            #     engagement + its log into a structured report and a Markdown
            #     rendering the browser downloads.
            HTTPClient("127.0.0.1", port, token=tok).call(
                "engagement.open", name="webui-report", authorization="SOW-RPT")
            HTTPClient("127.0.0.1", port, token=tok).call(
                "scope.add", list="allow", kind="ssid", value="Rpt-*")
            rep = HTTPClient("127.0.0.1", port).call("engagement.report")
            rmd = rep.get("markdown") or ""
            r_eng = (rep.get("report") or {}).get("engagement") or {}
            c("engagement.report (open) builds a Markdown client report from the log",
              rep.get("ok") is True
              and r_eng.get("authorization") == "SOW-RPT"
              and rmd.startswith("# POMEGRANATE engagement report")
              and "SOW-RPT" in rmd and "Rpt-*" in rmd and "## Timeline" in rmd,
              f"ok={rep.get('ok')} authz={r_eng.get('authorization')!r} "
              f"md_len={len(rmd)}")

            # 13. the open wigle op builds a WiGLE CSV over HTTP, no token
            wig = HTTPClient("127.0.0.1", port).call("wigle")
            c("the wigle op builds a WiGLE CSV over HTTP, no token",
              wig.get("ok") is True
              and (wig.get("csv") or "").startswith("WigleWifi-1.4")
              and "MAC,SSID,AuthMode" in (wig.get("csv") or ""),
              f"ok={wig.get('ok')} count={wig.get('count')}")

            # 14. engagement.deliver is gated and POSTs the report to the URL the
            #     operator gives (their collector); a loopback server records it.
            import http.server as _hs
            got = {}

            class _Collector(_hs.BaseHTTPRequestHandler):
                def log_message(self, *a):
                    pass

                def do_POST(self):
                    n = int(self.headers.get("Content-Length") or 0)
                    got["body"] = self.rfile.read(n).decode("utf-8", "replace")
                    got["ctype"] = self.headers.get("Content-Type")
                    self.send_response(202)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

            csrv = _hs.HTTPServer(("127.0.0.1", 0), _Collector)
            cport = csrv.server_address[1]
            threading.Thread(target=csrv.serve_forever, daemon=True).start()
            try:
                curl = f"http://127.0.0.1:{cport}/intake"
                d_no = HTTPClient("127.0.0.1", port).call("engagement.deliver",
                                                          url=curl)
                d_ok = HTTPClient("127.0.0.1", port, token=tok).call(
                    "engagement.deliver", url=curl)
                d_bad = HTTPClient("127.0.0.1", port, token=tok).call(
                    "engagement.deliver", url="ftp://nope/x")
                c("engagement.deliver is gated and POSTs the report to the collector",
                  d_no.get("ok") is False and d_no.get("auth") is True
                  and d_ok.get("ok") is True and d_ok.get("status") == 202
                  and "POMEGRANATE engagement report" in (got.get("body") or "")
                  and d_bad.get("ok") is False,
                  f"no_auth={d_no.get('auth')} ok={d_ok.get('ok')} "
                  f"status={d_ok.get('status')} got={len(got.get('body') or '')}B "
                  f"bad={d_bad.get('ok')}")
            finally:
                csrv.shutdown()
                csrv.server_close()
        finally:
            srv.shutdown()
            srv.server_close()

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
