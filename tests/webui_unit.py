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
and the whole read-only data path the page reads answers over HTTP with no token.
Standard library only; well under a second.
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
OPS = ["status", "engagement", "modules", "recon", "apwatch", "deauthwatch",
       "capture", "portal", "eviltwin"]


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

    # 3c. every element id the script looks up exists in the markup (catches a
    #     script/DOM drift -- e.g. a renamed header element -- with no browser)
    looked_up = set(re.findall(r'getElementById\(["\']([^"\']+)["\']\)', page))
    declared = set(re.findall(r'\bid=["\']([^"\']+)["\']', page))
    orphans = sorted(looked_up - declared)
    c("every getElementById target exists in the page", not orphans,
      f"missing ids: {orphans}")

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
        finally:
            srv.shutdown()
            srv.server_close()

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
