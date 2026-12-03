#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the DHCP server (no emulator, no radio).

    tests/dhcp_unit.py

Exercises the DHCP pieces without a radio: the packet codec (parse a DISCOVER,
build an OFFER/ACK/NAK and read the options back), the lease pool (first free,
sticky per MAC, a requested address, expiry, exhaustion, the reserved gateway),
the reply-destination rule, the subnet/pool derivation and configure
validation, and — the whole thing end to end — a live loopback round-trip of
the UDP server on an unprivileged port: DISCOVER → OFFER → REQUEST → ACK, with
the lease recorded. Pure, standard library, under a second.
"""
import pathlib
import socket
import struct
import sys
import threading

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import dhcp                             # noqa: E402

CLIENT = "06:4f:4d:00:00:aa"


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


class FakeCore:
    """the slice of the Daemon a module touches: a state dir and the log"""

    def __init__(self, state_dir="/tmp"):
        self.state_dir = state_dir
        self.events = []

    def log_event(self, **fields):
        self.events.append(fields)


def dhcp_packet(mac, xid, mtype, requested=None, ciaddr="0.0.0.0", flags=0):
    """build a BOOTREQUEST of @mtype from @mac (the client side, for tests)"""
    chaddr = bytes(int(x, 16) for x in mac.split(":"))
    b = struct.pack("!BBBB", 1, 1, len(chaddr), 0)      # op=REQUEST htype hlen
    b += struct.pack("!I", xid)
    b += struct.pack("!HH", 0, flags)
    b += socket.inet_aton(ciaddr) + socket.inet_aton("0.0.0.0")   # ci, yi
    b += socket.inet_aton("0.0.0.0") + socket.inet_aton("0.0.0.0")  # si, gi
    b += (chaddr + b"\x00" * 16)[:16] + b"\x00" * 192
    b += dhcp.MAGIC + struct.pack("!BBB", 53, 1, mtype)
    if requested:
        b += struct.pack("!BB", 50, 4) + socket.inet_aton(requested)
    return b + b"\xff"


def yiaddr_of(reply):
    return socket.inet_ntoa(reply[16:20])


def main():
    c = Checks()

    # 1. parse a DISCOVER: xid, mac, type, the requested address
    disc = dhcp_packet(CLIENT, 0xABCD, dhcp.DISCOVER, requested="10.42.0.123")
    p = dhcp.parse_packet(disc)
    c("a DISCOVER parses: op, xid, mac, type, requested address",
      p and p["op"] == 1 and p["xid"] == 0xABCD and p["mac"] == CLIENT and
      p["type"] == dhcp.DISCOVER and p["requested"] == "10.42.0.123", p)

    # 2. a too-short / non-DHCP packet is refused, not crashed on
    c("a short or non-DHCP packet is rejected (None), never an exception",
      dhcp.parse_packet(b"\x01\x01") is None and
      dhcp.parse_packet(b"\x00" * 300) is None)         # no magic cookie

    # 3. build an OFFER and read its options back
    pool = dhcp.LeasePool("10.42.0.1", "255.255.255.0", "10.42.0.100",
                          "10.42.0.200", dns=["10.42.0.1"], lease=3600)
    offer = dhcp.build_reply(p, dhcp.OFFER, "10.42.0.100", pool)
    op = dhcp.parse_packet(offer)
    opts = op["options"]
    c("an OFFER is a BOOTREPLY with yiaddr and the options (msg, server, "
      "lease, mask, router, dns)",
      op["op"] == 2 and yiaddr_of(offer) == "10.42.0.100" and
      opts[53][0] == dhcp.OFFER and
      socket.inet_ntoa(opts[54]) == "10.42.0.1" and
      struct.unpack("!I", opts[51])[0] == 3600 and
      socket.inet_ntoa(opts[1]) == "255.255.255.0" and
      socket.inet_ntoa(opts[3]) == "10.42.0.1" and
      socket.inet_ntoa(opts[6]) == "10.42.0.1", opts)

    # 4. a NAK carries only the message type and the server id
    nak = dhcp.parse_packet(dhcp.build_reply(p, dhcp.NAK, "0.0.0.0", pool))
    c("a NAK carries the message type and server id, and no lease/mask/router",
      nak["options"][53][0] == dhcp.NAK and 54 in nak["options"] and
      51 not in nak["options"] and 1 not in nak["options"] and
      3 not in nak["options"], nak["options"])

    # 5. the lease pool: first free, sticky per MAC, a requested address
    pool = dhcp.LeasePool("10.42.0.1", "255.255.255.0", "10.42.0.100",
                          "10.42.0.102", lease=100)
    a = pool.offer("aa:aa:aa:aa:aa:01")
    pool.commit("aa:aa:aa:aa:aa:01", a)
    b = pool.offer("aa:aa:aa:aa:aa:02", requested="10.42.0.102")
    again = pool.offer("aa:aa:aa:aa:aa:01")
    c("the pool hands the first free address, honours a free request, and is "
      "sticky per MAC",
      a == "10.42.0.100" and b == "10.42.0.102" and again == "10.42.0.100",
      (a, b, again))

    # 6. the gateway is reserved and the pool exhausts cleanly
    pool.commit("aa:aa:aa:aa:aa:02", "10.42.0.102")
    third = pool.offer("aa:aa:aa:aa:aa:03")             # .101 is the last free
    pool.commit("aa:aa:aa:aa:aa:03", third)
    full = pool.offer("aa:aa:aa:aa:aa:04")
    never = pool.offer("gw", requested="10.42.0.1")     # the reserved gateway
    c("the gateway address is reserved and an exhausted pool returns None",
      third == "10.42.0.101" and full is None and never == None, # noqa: E711
      (third, full, never))

    # 7. an expired lease is handed out again
    pool2 = dhcp.LeasePool("10.0.0.1", "255.255.255.0", "10.0.0.2", "10.0.0.2")
    pool2.commit("mac-x", "10.0.0.2", now=1000)         # expires at 1000+3600
    busy = pool2.offer("mac-y", now=2000)               # still held
    freed = pool2.offer("mac-y", now=1000 + 3600 + 1)   # expired -> reusable
    c("an expired lease is free again, a live one is not",
      busy is None and freed == "10.0.0.2", (busy, freed))

    # 8. reply destination: relay, unicast source, broadcast fallback
    relay = dhcp.reply_dest({"giaddr": "10.0.0.9", "flags": 0})
    uni = dhcp.reply_dest({"giaddr": "0.0.0.0", "flags": 0},
                          src=("127.0.0.1", 5555))
    bcast = dhcp.reply_dest({"giaddr": "0.0.0.0", "flags": 0},
                            src=("0.0.0.0", 68))
    c("a reply goes to a relay's giaddr, else a usable source, else broadcast",
      relay == ("10.0.0.9", 67) and uni == ("127.0.0.1", 5555) and
      bcast == ("255.255.255.255", 68), (relay, uni, bcast))

    # 9. the module: subnet/pool derivation, configure validation, describe
    m = dhcp.DHCP(FakeCore())
    m.configure(address="10.42.0.1/24")
    start, end = m._pool_bounds()
    d = m.describe()
    bad = []
    for kw in ({"address": "nope"}, {"address": "10.0.0.1/40"},
               {"dns": "1.2.3.4,bad"}, {"lease": "soon"}):
        try:
            dhcp.DHCP(FakeCore()).configure(**kw)
        except dhcp.ModuleError:
            bad.append(True)
    c("the module derives a .100-.254 pool on a /24, declares red/audit/no-tx, "
      "and rejects bad config",
      start == "10.42.0.100" and end == "10.42.0.250" and
      d["side"] == "red" and d["interfaces"] == ["audit"] and
      d["transmits"] is False and len(bad) == 4,
      (start, end, d["side"], d["transmits"], bad))

    # 10. a live loopback round-trip: DISCOVER -> OFFER -> REQUEST -> ACK
    pool = dhcp.LeasePool("10.42.0.1", "255.255.255.0", "10.42.0.100",
                          "10.42.0.200", dns=["10.42.0.1"], lease=600)
    leased = []
    srv = dhcp._DHCPServer(None, pool, port=0,
                           on_lease=lambda a, mac, ip: leased.append((a, mac, ip)))
    srv.start()
    cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    cli.settimeout(3)
    cli.bind(("127.0.0.1", 0))
    try:
        cli.sendto(dhcp_packet(CLIENT, 0x1111, dhcp.DISCOVER),
                   ("127.0.0.1", srv.port))
        offer = cli.recvfrom(2048)[0]
        off = dhcp.parse_packet(offer)
        yi = yiaddr_of(offer)
        cli.sendto(dhcp_packet(CLIENT, 0x1111, dhcp.REQUEST, requested=yi),
                   ("127.0.0.1", srv.port))
        ack = cli.recvfrom(2048)[0]
        ak = dhcp.parse_packet(ack)
        acked = [t for t in leased if t[0] == "ack"]
        held = pool.leases()
        c("live: DISCOVER yields an OFFER in the pool, REQUEST yields an ACK "
          "for it, and the lease is recorded",
          off["type"] == dhcp.OFFER and off["xid"] == 0x1111 and
          yi == "10.42.0.100" and ak["type"] == dhcp.ACK and
          yiaddr_of(ack) == yi and len(acked) == 1 and
          acked[0][2] == yi and len(held) == 1 and held[0]["mac"] == CLIENT,
          (off["type"], yi, ak["type"], acked, held))
    finally:
        cli.close()
        srv.stop()

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
