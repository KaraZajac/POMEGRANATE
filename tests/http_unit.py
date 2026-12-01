#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the token and the HTTP transport (no emulator).

    tests/http_unit.py

Covers the first-run token (minted once, persisted 0600, reloaded), the
fail-closed authentication gate on ``handle`` (read-only ops open, everything
else gated), and a live HTTP round-trip over a loopback-bound listener with and
without the token. The management-only *binding* is checked against a real
device in tests/http_check.py. Standard library only; well under a second.
"""
import http.client
import pathlib
import stat
import sys
import tempfile
import threading

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import daemon as dmod               # noqa: E402
from pomegranate.api import HTTPClient               # noqa: E402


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
    with tempfile.TemporaryDirectory() as tmp:
        sock = str(pathlib.Path(tmp) / "api.sock")
        d = dmod.Daemon(sock=sock, state_dir=tmp)

        # 1. the token is minted on first run, persisted 0600, and reloaded
        d._ensure_token()
        tok = d.token
        mode = stat.S_IMODE((pathlib.Path(tmp) / "token").stat().st_mode)
        d2 = dmod.Daemon(sock=sock, state_dir=tmp)
        d2._ensure_token()
        c("token minted once, persisted 0600, and reloaded unchanged",
          bool(tok) and mode == 0o600 and d2.token == tok,
          f"tok={bool(tok)} mode={oct(mode)} same={d2.token == tok}")

        # 2. the auth gate on handle(): read-only ops are open; state-changing
        #    ops (and the token) are refused without authentication
        st = d.handle({"op": "status"}, authenticated=False)
        sr = d.handle({"op": "set-role", "iface": "x0", "role": "audit"},
                      authenticated=False)
        tok_no = d.handle({"op": "token"}, authenticated=False)
        c("read-only open, state-changing gated, fail-closed",
          st.get("ok") is True and sr.get("ok") is False and
          sr.get("auth") is True and tok_no.get("ok") is False and
          tok_no.get("auth") is True, f"status={st} set={sr} token={tok_no}")

        # 3. an authenticated caller passes the gate
        tok_yes = d.handle({"op": "token"}, authenticated=True)
        opened = d.handle({"op": "engagement.open", "name": "unit",
                           "authorization": "SOW-1"}, authenticated=True)
        c("an authenticated caller gets the token and may change state",
          tok_yes.get("ok") is True and tok_yes.get("token") == tok and
          opened.get("ok") is True, f"token={tok_yes} open={opened}")

        # 4. a live HTTP round-trip over a loopback listener
        srv = dmod._HTTPServer(("127.0.0.1", 0), dmod._Handler)
        srv.core = d
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/health")
            health = conn.getresponse().status
            conn.close()

            open_ok = HTTPClient("127.0.0.1", port).call("status")
            write_no = HTTPClient("127.0.0.1", port).call(
                "scope.add", list="allow", kind="ssid", value="X")
            write_yes = HTTPClient("127.0.0.1", port, token=tok).call(
                "scope.add", list="allow", kind="ssid", value="Corp-*")
            tok_http = HTTPClient("127.0.0.1", port, token=tok).call("token")
        finally:
            srv.shutdown()
            srv.server_close()

        c("GET /health answers 200 over HTTP", health == 200, f"health={health}")
        c("a read-only call is served over HTTP without a token",
          open_ok.get("ok") is True and open_ok.get("version") is not None,
          f"status={open_ok}")
        c("a state-changing HTTP call is refused without the token, served "
          "with it",
          write_no.get("ok") is False and write_no.get("auth") is True and
          write_yes.get("ok") is True,
          f"without={write_no} with={write_yes}")
        c("the token itself is reachable over HTTP only with the token",
          tok_http.get("ok") is True and tok_http.get("token") == tok,
          f"token={tok_http}")

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
