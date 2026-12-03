#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks the captive / evil portal end to end on a running Flipper One.

    tests/portal_check.py [--keep]

Boots FlipperOneEmu, starts pomegranated, gives the MT7921 the audit role, opens
an engagement, and raises the portal on the audit radio. Then, from inside the
guest, it drives the portal the way a captured client's device would:
 - `modules` lists it — red, transmits nothing, needs an audit radio;
 - starting it puts the portal address on the Wi-Fi interface;
 - a DNS query for any name is answered with the portal's own IP (resolve-all);
 - GET / serves the sign-in page; an OS captive probe (`/generate_204`) is
   redirected to the portal, which is what makes the "sign in" sheet open;
 - a POSTed login is captured — the plaintext only in the on-disk evidence file,
   the username and a hash in the API and the engagement log;
 - stopping it takes the address back down.

Needs a Flipper OS build (scripts/fetch_os.py). Standard library only; run the
device checks one at a time.
"""
import argparse
import json
import os
import pathlib
import re
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import emu                                             # noqa: E402

ok = lambda r: r.get("ok") is True                     # noqa: E731
PORTAL_IP = "10.42.0.1"
PORTAL_CIDR = "10.42.0.1/24"
USER = "lureduser"
PASSWORD = "TopSecret123"

PROBE = f"""import http.client, json, socket, struct, sys, urllib.parse
IP = "{PORTAL_IP}"
out = {{}}


def dns_query(name, qtype=1):
    q = b"\\x12\\x34\\x01\\x00" + struct.pack("!HHHH", 1, 0, 0, 0)
    for lab in name.split("."):
        q += bytes([len(lab)]) + lab.encode()
    return q + b"\\x00" + struct.pack("!HH", qtype, 1)


try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(4)
    s.sendto(dns_query("connectivitycheck.gstatic.com"), (IP, 53))
    r = s.recvfrom(2048)[0]; s.close()
    out["dns"] = (socket.inet_ntoa(r[-4:])
                  if struct.unpack_from("!H", r, 6)[0] else None)
except Exception as e:
    out["dns_err"] = repr(e)
try:
    c = http.client.HTTPConnection(IP, 80, timeout=6); c.request("GET", "/")
    resp = c.getresponse(); body = resp.read().decode("utf-8", "replace"); c.close()
    out["get"] = resp.status; out["form"] = 'name="password"' in body
except Exception as e:
    out["get_err"] = repr(e)
try:
    c = http.client.HTTPConnection(IP, 80, timeout=6)
    c.request("GET", "/generate_204")
    resp = c.getresponse(); resp.read(); c.close()
    out["probe"] = resp.status; out["loc"] = resp.getheader("Location")
except Exception as e:
    out["probe_err"] = repr(e)
try:
    b = urllib.parse.urlencode({{"username": "{USER}", "password": "{PASSWORD}"}})
    c = http.client.HTTPConnection(IP, 80, timeout=6)
    c.request("POST", "/submit", b,
              {{"Content-Type": "application/x-www-form-urlencoded"}})
    resp = c.getresponse(); resp.read(); c.close()
    out["post"] = resp.status
except Exception as e:
    out["post_err"] = repr(e)
print("PROBE " + json.dumps(out))
"""


def portal_status(con):
    return emu.pomctl(con, "portal").get("status", {})


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true",
                    help="keep the device afterwards")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    name = f"pomportal-{os.getpid()}"
    d, con = emu.boot(name)
    try:
        emu.ship(con)
        s0 = emu.start_daemon(con)
        mods = emu.pomctl(con, "modules")
        p = next((m for m in mods.get("modules", [])
                  if m["name"] == "portal"), None)
        check("portal is listed: red, transmits nothing, needs an audit radio",
              bool(s0 and ok(s0)) and p is not None and p["side"] == "red" and
              p["transmits"] is False and p["interfaces"] == ["audit"],
              f"modules={mods} log={emu.daemon_log(con)}")

        wifi = [i["name"] for i in
                emu.pomctl(con, "interfaces").get("interfaces", [])
                if i["kind"] == "wifi"]
        if not wifi:
            check("a Wi-Fi radio is present to audit", False)
        else:
            w = wifi[0]
            emu.pomctl(con, f"set-role {w} audit")
            emu.pomctl(con, "engagement-open --name portal --operator me "
                            "--authz SOW-PORTAL")
            emu.pomctl(con, f"module configure portal --address {PORTAL_CIDR} "
                            "--title 'Airport Wi-Fi' --message 'Sign in to "
                            "continue'")
            start = emu.pomctl(con, "module start portal")
            st = (start.get("module") or {}).get("status", {})
            on_iface = PORTAL_IP in " ".join(
                con.run(f"ip -o addr show {w} 2>&1", 20) or [])
            check("the portal starts and its address is on the Wi-Fi interface",
                  ok(start) and st.get("running") is True and
                  st.get("iface") == w and on_iface,
                  f"start={start} dns_error={st.get('dns_error')} "
                  f"iface={con.run(f'ip -o addr show {w}', 20)}")

            # drive it as a captured client's device would
            probe = emu.ship_text(con, PROBE, "probe.py")
            out = con.run(f"python3 {probe} 2>&1", 40) or []
            line = next((x for x in out if x.strip().startswith("PROBE ")), "")
            m = re.search(r"PROBE (\{.*\})", line)
            res = json.loads(m.group(1)) if m else {}
            check("a DNS query for any name resolves to the portal "
                  "(resolve-all)", res.get("dns") == PORTAL_IP,
                  f"probe={res} dns_up={portal_status(con).get('dns_up')} "
                  f"dns_error={portal_status(con).get('dns_error')}")
            check("GET / serves the sign-in page, and an OS captive probe is "
                  "redirected to the portal",
                  res.get("get") == 200 and res.get("form") is True and
                  res.get("probe") == 302 and
                  str(res.get("loc", "")).startswith(f"http://{PORTAL_IP}"),
                  f"probe={res}")
            check("a submitted login is accepted (POST /submit -> 200)",
                  res.get("post") == 200, f"probe={res}")

            # what the operator sees: the capture, by username + hash only
            pst = portal_status(con)
            caps = emu.pomctl(con, "portal").get("captures", [])
            cap = caps[0] if caps else {}
            check("the API reports the capture by username and hash, never the "
                  "plaintext password",
                  pst.get("captures", 0) >= 1 and cap.get("username") == USER
                  and bool(cap.get("hash")) and "password" not in cap and
                  PASSWORD not in json.dumps(caps), f"status={pst} caps={caps}")

            # the evidence file holds the plaintext
            eviction = "\n".join(con.run(
                "sudo cat /var/lib/pomegranate/captures/portal.jsonl "
                "2>/dev/null", 20) or [])
            check("the plaintext credential is written to the on-disk evidence "
                  "file",
                  PASSWORD in eviction and USER in eviction, eviction[:200])

            events = [row for row in emu.pomctl(con, "log").get("log", [])
                      if row.get("event") == "portal.capture"]
            check("the engagement log records the capture (username + hash)",
                  any(e.get("username") == USER and e.get("hash")
                      for e in events) and
                  not any("password" in e for e in events), events)

            stop = emu.pomctl(con, "module stop portal")
            still = PORTAL_IP in " ".join(
                con.run(f"ip -o addr show {w} 2>&1", 20) or [])
            check("stopping the portal takes its address back down",
                  ok(stop) and portal_status(con).get("running") is False and
                  not still, f"stop={stop} iface_has_ip={still}")
    finally:
        emu.stop(name)
    if not args.keep and d.is_dir() and d.name.startswith("pomportal-"):
        import shutil
        shutil.rmtree(d, ignore_errors=True)
    print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
          f"{time.time() - t0:.0f} s")
    return 1 if check.failed else 0


if __name__ == "__main__":
    sys.exit(main())
