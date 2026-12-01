#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks the HTTP transport and the API token on a running Flipper One.

    tests/http_check.py [--keep]

Boots FlipperOneEmu, ships the pomegranate package into the guest, and drives
the second transport:
 - the service starts with a first-run token and an HTTP transport;
 - giving an interface the management role binds the HTTP listener to that
   interface's address — and nowhere else (it is refused on loopback);
 - a read-only call is served over HTTP with no token;
 - a state-changing call over HTTP is refused without the token and served with
   it, and the change is then visible over the Unix socket;
 - the token itself is reachable over HTTP only with the token;
 - the local socket still authorizes a state-changing call with no token (the
   peer is trusted by the socket's permissions).

Needs a Flipper OS build in the emulator (scripts/fetch_os.py). Standard
library only.
"""
import argparse
import os
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import emu                                           # noqa: E402

ok = lambda r: r.get("ok") is True                   # noqa: E731
ADDR = "10.23.45.1"                                  # a test management address


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true",
                    help="keep the device afterwards")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    name = f"pomhttp-{os.getpid()}"
    d, con = emu.boot(name)
    bound = f"{ADDR}:{emu.HTTP_PORT}"
    try:
        emu.ship(con)
        s0 = emu.start_daemon(con)
        check("pomegranated is up with a first-run token and an HTTP transport",
              bool(s0 and ok(s0)) and isinstance(s0.get("http"), list) and
              s0.get("token_set") is True,
              f"status={s0} log={emu.daemon_log(con)}")

        # the token is readable over the trusted local socket
        tok = emu.token(con)
        check("the API token is readable over the local socket",
              bool(tok) and isinstance(tok, str), f"token={tok!r}")

        # 1. give an interface the management role + an address; the HTTP
        #    listener binds there
        ifr = emu.pomctl(con, "interfaces")
        ifaces = ifr.get("interfaces", []) if ok(ifr) else []
        eth = [i["name"] for i in ifaces if i["kind"] == "ethernet"]
        wifi = [i["name"] for i in ifaces if i["kind"] == "wifi"]
        others = [i["name"] for i in ifaces if i["name"] != "lo"]
        mgmt = (eth or wifi or others or [None])[0]
        emu.ifup_addr(con, mgmt, f"{ADDR}/24")
        sr = emu.pomctl(con, f"set-role {mgmt} management")
        is_bound = False
        for _ in range(20):
            if bound in (emu.pomctl(con, "status").get("http") or []):
                is_bound = True
                break
            time.sleep(1)
        check("the management role binds the HTTP listener to the interface's "
              "address",
              ok(sr) and mgmt is not None and is_bound,
              f"iface={mgmt} set={sr} status_http="
              f"{emu.pomctl(con, 'status').get('http')}")

        # 2. a read-only call is served over HTTP with no token
        r_read = emu.pomctl_http(con, ADDR, "status")
        check("a read-only call is served over HTTP without a token",
              ok(r_read) and r_read.get("version") is not None,
              f"status={r_read}")

        # 3. a state-changing call is refused over HTTP without the token and
        #    served with it
        w_no = emu.pomctl_http(
            con, ADDR, "engagement-open --name httptest --authz SOW-9")
        w_yes = emu.pomctl_http(
            con, ADDR, "engagement-open --name httptest --authz SOW-9", tok=tok)
        check("a state-changing HTTP call is refused without the token and "
              "served with it",
              w_no.get("ok") is False and w_no.get("auth") is True and
              ok(w_yes), f"without={w_no} with={w_yes}")

        # 4. the change is visible over the Unix socket (one API, two transports)
        seen = emu.pomctl(con, "engagement")
        eng = seen.get("engagement") or {}
        check("the HTTP write is visible over the socket (one API, two "
              "transports)",
              ok(seen) and eng.get("name") == "httptest" and
              eng.get("authorization") == "SOW-9", f"engagement={seen}")

        # 5. the token itself is gated over HTTP
        t_no = emu.pomctl_http(con, ADDR, "token")
        t_yes = emu.pomctl_http(con, ADDR, "token", tok=tok)
        check("the token is reachable over HTTP only with the token",
              t_no.get("ok") is False and t_no.get("auth") is True and
              ok(t_yes) and t_yes.get("token") == tok,
              f"without={t_no} with={t_yes}")

        # 6. the HTTP transport is on management only — refused on loopback
        p_mgmt = emu.http_probe(con, bound, "/health")
        p_lo = emu.http_probe(con, f"127.0.0.1:{emu.HTTP_PORT}", "/health")
        check("the HTTP transport answers on management and is unreachable on "
              "loopback",
              p_mgmt == 200 and isinstance(p_lo, str),
              f"management={p_mgmt} loopback={p_lo}")

        # 7. the local socket still authorizes a state change with no token
        closed = emu.pomctl(con, "engagement-close")
        check("the local socket authorizes a state-changing call with no token",
              ok(closed), f"closed={closed}")
    finally:
        emu.stop(name)
    if not args.keep and d.is_dir() and d.name.startswith("pomhttp-"):
        import shutil
        shutil.rmtree(d, ignore_errors=True)
    print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
          f"{time.time() - t0:.0f} s")
    return 1 if check.failed else 0


if __name__ == "__main__":
    sys.exit(main())
