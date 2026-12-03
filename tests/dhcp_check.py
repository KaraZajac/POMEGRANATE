#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks the DHCP server on a running Flipper One.

    tests/dhcp_check.py [--keep]

Boots FlipperOneEmu, ships the pomegranate package into the guest, and drives
the `dhcp` module over the API. The emulator's built-in Wi-Fi clients associate
but speak no IP (no DHCP), so this does not drive a lease over the air; it proves
the parts that need the real device and kernel:
 - `dhcp` is listed — red, transmits nothing, needs an audit radio;
 - started on the real MT7921 audit radio it binds udp/67 and puts the gateway
   address (10.42.0.1/24) on the Wi-Fi interface;
 - the firewall admits the client zone to the portal's HTTP (tcp 80) and
   redirects stray client DNS/HTTP to the device — applied by the real nft;
 - the engagement log records dhcp.start;
 - a DISCOVER -> OFFER -> REQUEST -> ACK exchange, run on the device against the
   real dhcp.py server over loopback, hands out a lease in the pool (the lease
   the client would get once an IP-speaking client lands);
 - stopping it frees udp/67.

Needs a Flipper OS build (scripts/fetch_os.py). Standard library only.
"""
import argparse
import os
import pathlib
import re
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import emu                                               # noqa: E402

ok = lambda r: r.get("ok") is True                       # noqa: E731
GW = "10.42.0.1"
CIDR = "10.42.0.1/24"
POOL0 = "10.42.0.100"

# a loopback DHCP exchange run inside the guest against the real dhcp.py server:
# DISCOVER -> OFFER, then REQUEST -> ACK. Proves the server code hands out a
# correct lease on the device (an IP-speaking client is emulator work; the air
# transport already carries the frames, see the project notes).
PROBE = f'''
import sys, socket, struct
sys.path.insert(0, "{emu.OPT}")
from pomegranate import dhcp

MAC = "06:4f:4d:00:00:bb"

def pkt(mt, requested=None):
    ch = bytes(int(x, 16) for x in MAC.split(":"))
    b = struct.pack("!BBBB", 1, 1, len(ch), 0) + struct.pack("!I", 0x2222)
    b += struct.pack("!HH", 0, 0) + socket.inet_aton("0.0.0.0") * 4
    b += (ch + bytes(16))[:16] + bytes(192) + dhcp.MAGIC
    b += struct.pack("!BBB", 53, 1, mt)
    if requested:
        b += struct.pack("!BB", 50, 4) + socket.inet_aton(requested)
    return b + bytes([255])

try:
    pool = dhcp.LeasePool("{GW}", "255.255.255.0", "{POOL0}", "10.42.0.200",
                          dns=["{GW}"], lease=600)
    srv = dhcp._DHCPServer(None, pool, port=0)
    srv.start()
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    c.settimeout(3)
    c.bind(("127.0.0.1", 0))
    c.sendto(pkt(dhcp.DISCOVER), ("127.0.0.1", srv.port))
    off = c.recvfrom(2048)[0]
    yi = socket.inet_ntoa(off[16:20])
    ot = dhcp.parse_packet(off)["type"]
    c.sendto(pkt(dhcp.REQUEST, requested=yi), ("127.0.0.1", srv.port))
    ack = c.recvfrom(2048)[0]
    ak = dhcp.parse_packet(ack)
    print("RESULT", "offer", ot, "yi", yi, "acktype", ak["type"],
          "ackip", socket.inet_ntoa(ack[16:20]))
    srv.stop()
    c.close()
except Exception as e:
    print("RESULT error", type(e).__name__, e)
'''


def status(con):
    return (emu.pomctl(con, "module status dhcp").get("module") or {}) \
        .get("status", {})


def _int(lines):
    for ln in reversed(lines or []):
        ln = (ln or "").strip()
        if ln.isdigit():
            return int(ln)
    return None


def udp67(con):
    """how many UDP sockets are bound to :67 in the guest (the DHCP server).
    ss's 4th column is the local address:port; fall back to /proc/net/udp
    (local port 67 = hex 0043) if ss is unavailable."""
    n = _int(con.run("sudo ss -lun 2>/dev/null | awk '$4 ~ /:67$/' | wc -l", 15))
    if n is not None and n > 0:
        return n
    return _int(con.run("grep -ciE '^[[:space:]]*[0-9]+:[[:space:]]*[0-9A-F]+:"
                        "0043' /proc/net/udp 2>/dev/null", 15)) or (n or 0)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true",
                    help="keep the device afterwards")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    name = f"pomdhcp-{os.getpid()}"
    d, con = emu.boot(name)
    try:
        emu.ship(con)
        s0 = emu.start_daemon(con)
        mods = emu.pomctl(con, "modules")
        dmod = next((m for m in mods.get("modules", [])
                     if m["name"] == "dhcp"), None)
        check("dhcp is listed: red, transmits nothing, needs an audit radio",
              bool(s0 and ok(s0)) and dmod is not None and
              dmod["side"] == "red" and dmod["transmits"] is False and
              dmod["interfaces"] == ["audit"],
              f"modules={mods} log={emu.daemon_log(con)}")

        ifaces = emu.pomctl(con, "interfaces").get("interfaces", [])
        wifi = [i["name"] for i in ifaces if i["kind"] == "wifi"]
        if not wifi:
            check("a Wi-Fi radio is present to audit", False, f"ifaces={ifaces}")
        else:
            w = wifi[0]
            con.run(f"sudo nmcli dev set {w} managed no 2>/dev/null; echo ok", 20)
            emu.pomctl(con, f"set-role {w} audit")
            emu.pomctl(con, "engagement-open --name dhcp --operator me "
                            "--client Lab --authz SOW-DHCP")
            emu.pomctl(con, f"module configure dhcp --address {CIDR} "
                            f"--pool-start {POOL0} --pool-end 10.42.0.200 "
                            f"--lease 600")
            base = udp67(con)           # the image runs its own DHCP for USB
            start = emu.pomctl(con, "module start dhcp")
            st = status(con)
            up = udp67(con)
            addr = " ".join(con.run(f"ip addr show {w} 2>&1", 20) or [])
            check("dhcp starts on the audit radio: udp/67 bound, the gateway "
                  "address on the Wi-Fi interface",
                  ok(start) and st.get("running") is True and
                  st.get("ip") == GW and st.get("iface") == w and
                  up == base + 1 and CIDR in addr,
                  f"start={start} status={st} base={base} up={up} "
                  f"addr={addr} log={emu.daemon_log(con)}")

            check("the pool is in the client subnet with the device as router",
                  st.get("pool") == f"{POOL0}-10.42.0.200" and
                  st.get("dns") == [GW] and st.get("mask") == "255.255.255.0",
                  f"status={st}")

            # the firewall (real nft): HTTP admit for the portal + the captive
            # redirect, with the audit radio in the CLIENTS zone
            rules = "\n".join(emu.nft(con, "list table ip pomegranate"))
            check("the firewall admits the client zone to the portal's HTTP and "
                  "redirects stray DNS/HTTP (applied by nft)",
                  ("tcp dport { 53, 80 }" in rules or
                   "dport { 53, 80}" in rules or "80 }" in rules) and
                  "redirect to :80" in rules and "redirect to :53" in rules and
                  w in rules, rules)

            log = emu.pomctl(con, "log").get("log", [])
            events = [row.get("event") for row in log]
            check("the engagement log records dhcp.start",
                  "dhcp.start" in events, events)

            # a lease handed out on the device against the real server code
            emu.ship_text(con, PROBE, "dhcpprobe.py")
            out = " ".join(con.run(f"sudo env PYTHONPATH={emu.OPT} python3 "
                                   f"/tmp/dhcpprobe.py 2>&1", 30) or [])
            m = re.search(r"RESULT offer (\d+) yi (\S+) acktype (\d+) ackip "
                          r"(\S+)", out)
            check("a DISCOVER yields an OFFER and REQUEST an ACK, leasing a "
                  "pool address on the device",
                  bool(m) and m.group(1) == "2" and m.group(2) == POOL0 and
                  m.group(3) == "5" and m.group(4) == POOL0,
                  f"probe out: {out}")

            stop = emu.pomctl(con, "module stop dhcp")
            down = udp67(con)
            check("stopping dhcp frees udp/67 (back to the image's baseline)",
                  ok(stop) and status(con).get("running") is False and
                  down == base, f"stop={stop} base={base} down={down}")
    finally:
        emu.stop(name)
    if not args.keep and d.is_dir() and d.name.startswith("pomdhcp-"):
        import shutil
        shutil.rmtree(d, ignore_errors=True)
    print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
          f"{time.time() - t0:.0f} s")
    return 1 if check.failed else 0


if __name__ == "__main__":
    sys.exit(main())
