# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""DHCP for a rogue AP's clients — the lease that lands a client on the portal.

Once the rogue AP (rogueap.py) has a client associated, that client has no
address until something answers its DHCP. On a real engagement that is dnsmasq;
the Flipper OS image has no dnsmasq, and POMEGRANATE is stdlib-only, so this is
our own small DHCPv4 server. It hands the client an address in the portal's
subnet with the device as its router and its DNS — so the client's name lookups
go to the portal's resolve-all responder (portal.py) and the rest of its traffic
routes out through the uplink (the firewall's CLIENTS zone and NAT, M2).

It is what makes a client *land*: the rogue AP associates it, this gives it an
address pointed at the device, the firewall admits the client zone to the
portal's DNS/HTTP and bends stray :53/:80 to the portal, and the portal stands in
front of it. It puts nothing on the air itself — it is DATA behind the
already-gated rogue AP, like the portal — so ``transmits`` is false; its start,
its stop and each committed lease go into the engagement log.

The packet codec and the lease pool are pure and unit-tested (a full
DISCOVER → OFFER → REQUEST → ACK round-trip runs over loopback with no radio);
the module binds the UDP server to the audit interface.
"""
import socket
import struct
import threading
import time

from . import radio
from .module import Module, ModuleError, audit_wifi, register

# DHCP message types (option 53)
DISCOVER, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE, INFORM = range(1, 9)
MAGIC = b"\x63\x82\x53\x63"             # the BOOTP options magic cookie
SERVER_PORT, CLIENT_PORT = 67, 68
BROADCAST = "255.255.255.255"


# --- addresses (pure) ------------------------------------------------------

def _ip2int(ip):
    return struct.unpack("!I", socket.inet_aton(ip))[0]


def _int2ip(n):
    return socket.inet_ntoa(struct.pack("!I", n & 0xffffffff))


def _mask_int(prefix):
    return (0xffffffff << (32 - prefix)) & 0xffffffff if prefix else 0


def _mask_str(prefix):
    return _int2ip(_mask_int(prefix))


# --- the packet codec (pure) ----------------------------------------------

def parse_packet(data):
    """parse a BOOTP/DHCP packet into a dict, or None if it is not one. Keeps
    the fields a server acts on: the transaction id, the broadcast flag, the
    client's current address and hardware address, the relay's giaddr, the
    message type (option 53), the requested address (option 50) and the
    hostname (option 12)."""
    if len(data) < 240:                                 # 236 BOOTP + 4 magic
        return None
    if data[236:240] != MAGIC:
        return None
    op, htype, hlen, _hops = struct.unpack_from("!BBBB", data, 0)
    (xid,) = struct.unpack_from("!I", data, 4)
    secs, flags = struct.unpack_from("!HH", data, 8)
    ciaddr = socket.inet_ntoa(data[12:16])
    giaddr = socket.inet_ntoa(data[24:28])
    hlen = hlen if 0 < hlen <= 16 else 6
    chaddr = data[28:28 + hlen]
    opts, off = {}, 240
    while off < len(data):
        code = data[off]
        if code == 255:                                 # end
            break
        if code == 0:                                   # pad
            off += 1
            continue
        if off + 1 >= len(data):
            break
        ln = data[off + 1]
        off += 2
        if off + ln > len(data):
            break
        opts[code] = data[off:off + ln]
        off += ln
    mac = ":".join("%02x" % b for b in chaddr) or None
    mtype = opts[53][0] if opts.get(53) else None
    requested = (socket.inet_ntoa(opts[50])
                 if len(opts.get(50, b"")) == 4 else None)
    hostname = (opts[12].decode("latin-1", "replace")
                if opts.get(12) else None)
    return {"op": op, "xid": xid, "secs": secs, "flags": flags,
            "ciaddr": ciaddr, "giaddr": giaddr, "chaddr": chaddr, "mac": mac,
            "type": mtype, "requested": requested, "hostname": hostname,
            "options": opts}


def _opt(code, payload):
    return struct.pack("!BB", code, len(payload)) + payload


def build_reply(req, msg_type, yiaddr, pool):
    """a BOOTREPLY of @msg_type offering @yiaddr, carrying @pool's options
    (server id, lease time, subnet mask, router, DNS). A NAK carries only the
    message type and the server id, per RFC 2131. Pure — no sockets."""
    chaddr = req["chaddr"] or b"\x00" * 6
    hlen = len(chaddr)
    b = struct.pack("!BBBB", 2, 1, hlen, 0)             # op=REPLY htype=eth hlen
    b += struct.pack("!I", req["xid"])
    b += struct.pack("!HH", 0, req["flags"])            # secs, flags (echoed)
    b += socket.inet_aton("0.0.0.0")                    # ciaddr
    b += socket.inet_aton(yiaddr)                       # yiaddr (the offer)
    b += socket.inet_aton(pool.server_ip)               # siaddr (us)
    b += socket.inet_aton(req.get("giaddr") or "0.0.0.0")   # giaddr (echoed)
    b += (chaddr + b"\x00" * 16)[:16]                   # chaddr, padded
    b += b"\x00" * 192                                  # sname(64) + file(128)
    b += MAGIC
    b += _opt(53, bytes([msg_type]))
    b += _opt(54, socket.inet_aton(pool.server_ip))     # server identifier
    if msg_type != NAK:
        b += _opt(51, struct.pack("!I", pool.lease))    # lease time
        b += _opt(1, socket.inet_aton(pool.mask))       # subnet mask
        b += _opt(3, socket.inet_aton(pool.router))     # router
        if pool.dns:
            b += _opt(6, b"".join(socket.inet_aton(d) for d in pool.dns))
    b += b"\xff"                                        # end
    return b


def reply_dest(req, src=None):
    """where a reply to @req goes (RFC 2131 §4.1, with a pragmatic unicast to a
    known source): a relay agent's giaddr; else the request's own source when it
    is a usable unicast (a renewing client, or a local probe over loopback);
    else a broadcast, for an initial request that cannot yet receive a unicast
    at an address it does not have."""
    if (req.get("giaddr") or "0.0.0.0") != "0.0.0.0":
        return (req["giaddr"], SERVER_PORT)
    if src and src[0] and src[0] != "0.0.0.0" and src[1]:
        return (src[0], src[1])
    return (BROADCAST, CLIENT_PORT)


# --- the lease pool (pure) -------------------------------------------------

class LeasePool:
    """hands out addresses in a subnet, one remembered lease per MAC. Pure: no
    sockets and no wall clock beyond a @now the caller may pass, so it is
    unit-testable. The server's own address (and the router, if different) are
    reserved and never handed out."""

    def __init__(self, server_ip, mask, start, end, dns=None, lease=3600,
                 router=None):
        self.server_ip = server_ip
        self.mask = mask
        self.start_ip, self.end_ip = start, end
        self._start, self._end = _ip2int(start), _ip2int(end)
        self.router = router or server_ip
        self.dns = list(dns) if dns else [self.router]
        self.lease = int(lease)
        self._reserved = {_ip2int(server_ip), _ip2int(self.router)}
        self._by_mac = {}                               # mac -> [ip_int, expiry]
        self._by_ip = {}                                # ip_int -> mac

    def _free(self, n, mac, now):
        if n in self._reserved:
            return False
        owner = self._by_ip.get(n)
        if owner is None or owner == mac:
            return True
        return self._by_mac.get(owner, [0, 0])[1] <= now    # an expired lease

    def offer(self, mac, requested=None, now=None):
        """an address for @mac: its current lease if still good, else the one it
        asks for if that is free and in range, else the lowest free address;
        None if the pool is exhausted."""
        now = time.time() if now is None else now
        cur = self._by_mac.get(mac)
        if cur and self._free(cur[0], mac, now):
            return _int2ip(cur[0])
        if requested:
            try:
                r = _ip2int(requested)
            except OSError:
                r = None
            if r is not None and self._start <= r <= self._end and \
                    self._free(r, mac, now):
                return requested
        for n in range(self._start, self._end + 1):
            if self._free(n, mac, now):
                return _int2ip(n)
        return None

    def commit(self, mac, ip, now=None):
        """record @mac's lease on @ip (a REQUEST → ACK); return the expiry"""
        now = time.time() if now is None else now
        n = _ip2int(ip)
        cur = self._by_mac.get(mac)
        if cur and cur[0] != n:
            self._by_ip.pop(cur[0], None)
        self._by_mac[mac] = [n, now + self.lease]
        self._by_ip[n] = mac
        return now + self.lease

    def release(self, mac):
        cur = self._by_mac.pop(mac, None)
        if cur:
            self._by_ip.pop(cur[0], None)

    def leases(self, now=None):
        now = time.time() if now is None else now
        return [{"mac": m, "ip": _int2ip(v[0]),
                 "expires_in": max(0, int(v[1] - now))}
                for m, v in sorted(self._by_mac.items())]


# --- the UDP server --------------------------------------------------------

class _DHCPServer:
    """a UDP DHCPv4 server answering from a LeasePool. Bound to one interface
    (``SO_BINDTODEVICE``) so it serves only the rogue AP's clients, never the
    uplink or management. Replies per reply_dest: broadcast for an initial
    request, unicast to a renewing client or a local probe. The port is
    configurable so a unit test can bind an unprivileged ephemeral one."""

    def __init__(self, iface, pool, port=SERVER_PORT, on_lease=None):
        self.iface, self.pool, self.port = iface, pool, port
        self.on_lease = on_lease                        # cb(action, mac, ip)
        self._sock = None
        self._thread = None
        self._stop = threading.Event()

    def start(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        if self.iface:
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE,
                             self.iface.encode())
            except OSError:
                pass                                    # needs CAP_NET_RAW
        s.bind(("", self.port))
        self.port = s.getsockname()[1]                  # resolve an ephemeral 0
        s.settimeout(0.3)
        self._sock = s
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self):
        while not self._stop.is_set():
            try:
                data, src = self._sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self._handle(data, src)
            except Exception:
                pass                                    # never die on a packet

    def _handle(self, data, src):
        req = parse_packet(data)
        if not req or req["op"] != 1 or not req["mac"]:
            return
        mt, pool = req["type"], self.pool
        if mt == DISCOVER:
            ip = pool.offer(req["mac"], req["requested"])
            if ip is None:
                return
            self._send(build_reply(req, OFFER, ip, pool), reply_dest(req, src))
            self._notify("offer", req["mac"], ip)
        elif mt == REQUEST:
            want = req["requested"] or (req["ciaddr"]
                                        if req["ciaddr"] != "0.0.0.0" else None)
            ip = pool.offer(req["mac"], want)
            if ip is None or (want and ip != want):     # cannot grant: NAK
                self._send(build_reply(req, NAK, "0.0.0.0", pool),
                           reply_dest(req, src))
                return
            pool.commit(req["mac"], ip)
            self._send(build_reply(req, ACK, ip, pool), reply_dest(req, src))
            self._notify("ack", req["mac"], ip)
        elif mt == RELEASE:
            pool.release(req["mac"])
            self._notify("release", req["mac"], req["ciaddr"])

    def _send(self, pkt, dest):
        try:
            self._sock.sendto(pkt, dest)
        except OSError:
            pass

    def _notify(self, action, mac, ip):
        if self.on_lease:
            try:
                self.on_lease(action, mac, ip)
            except Exception:
                pass

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=1.5)
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        self._sock = self._thread = None


# --- the module ------------------------------------------------------------

@register
class DHCP(Module):
    NAME = "dhcp"
    SIDE = "red"
    INTERFACES = ("audit",)
    TRANSMITS = False

    def __init__(self, core):
        super().__init__(core)
        self._cidr = "10.42.0.1/24"
        self._ip = "10.42.0.1"
        self._prefix = 24
        self._pool_start = None                         # derived if unset
        self._pool_end = None
        self._dns = None                                # list; default [gw]
        self._lease = 3600
        self._iface = None
        self._srv = None
        self._pool = None
        self._running = False
        self._started = None
        self._error = None

    # --- configuration -------------------------------------------------

    def configure(self, address=None, pool_start=None, pool_end=None,
                  dns=None, lease=None):
        if self._running:
            raise ModuleError("dhcp: configure it before starting it")
        if address is not None:
            self._set_address(address)
        if pool_start is not None:
            self._pool_start = self._valid_ip(pool_start, "pool_start")
        if pool_end is not None:
            self._pool_end = self._valid_ip(pool_end, "pool_end")
        if dns is not None:
            self._dns = self._parse_dns(dns)
        if lease is not None:
            try:
                self._lease = int(lease)
            except (TypeError, ValueError):
                raise ModuleError(f"dhcp: bad lease {lease!r}")

    def _set_address(self, address):
        cidr = str(address)
        ip = cidr.split("/", 1)[0]
        self._valid_ip(ip, "address")
        prefix = 24
        if "/" in cidr:
            try:
                prefix = int(cidr.split("/", 1)[1])
            except ValueError:
                raise ModuleError(f"dhcp: bad prefix in {address!r}")
            if not 1 <= prefix <= 30:
                raise ModuleError(f"dhcp: prefix out of range in {address!r}")
        self._ip, self._prefix, self._cidr = ip, prefix, f"{ip}/{prefix}"

    def _valid_ip(self, v, what):
        try:
            socket.inet_aton(str(v))
        except OSError:
            raise ModuleError(f"dhcp: bad {what} {v!r}")
        return str(v)

    def _parse_dns(self, dns):
        items = dns if isinstance(dns, (list, tuple)) else str(dns).split(",")
        return [self._valid_ip(d.strip(), "dns") for d in items if str(d).strip()]

    def _pool_bounds(self):
        """the (start, end) addresses of the pool, from the subnet and any
        configured bounds: by default .100 up to four below the broadcast,
        clamped into the usable host range."""
        net = _ip2int(self._ip) & _mask_int(self._prefix)
        bcast = net | (~_mask_int(self._prefix) & 0xffffffff)
        lo, hi = net + 1, bcast - 1
        start = _ip2int(self._pool_start) if self._pool_start else min(net + 100, hi)
        end = _ip2int(self._pool_end) if self._pool_end else max(hi - 4, lo)
        start, end = max(start, lo), min(end, hi)
        if start > end:
            start, end = lo, hi
        return _int2ip(start), _int2ip(end)

    def _make_pool(self):
        start, end = self._pool_bounds()
        return LeasePool(self._ip, _mask_str(self._prefix), start, end,
                         dns=self._dns or [self._ip], lease=self._lease,
                         router=self._ip)

    # --- lifecycle -----------------------------------------------------

    def start(self):
        if self._running:
            return
        if not radio.ip_path():
            raise ModuleError("dhcp: ip not found (cannot assign the gateway "
                              "address)")
        iface = audit_wifi(self.core.state_dir)
        if not iface:
            raise ModuleError("dhcp: no audit radio — give a Wi-Fi interface "
                              "the audit role first (dhcp serves the rogue AP's "
                              "clients)")
        # the gateway address on the client subnet; idempotent, so the portal
        # may already have put it there (either module can start first). dhcp
        # does not take it back down on stop — the portal shares this one
        # address and owns its teardown.
        if not radio.address_add(iface, self._cidr):
            raise ModuleError(f"dhcp: could not put {self._cidr} on {iface}")
        pool = self._make_pool()
        srv = _DHCPServer(iface, pool, on_lease=self._on_lease)
        try:
            srv.start()
        except OSError as e:
            self._error = str(e)
            raise ModuleError(f"dhcp: cannot bind udp/67 on {iface}: {e}")
        self._iface, self._srv, self._pool = iface, srv, pool
        self._running, self._error = True, None
        self._started = time.time()
        self.core.log_event(event="dhcp.start", address=self._cidr, iface=iface,
                            pool=f"{pool.start_ip}-{pool.end_ip}",
                            lease=self._lease)

    def stop(self):
        was = self._running
        if self._srv:
            self._srv.stop()
            self._srv = None
        self._running, self._iface, self._pool = False, None, None
        if was:
            self.core.log_event(event="dhcp.stop", address=self._cidr)

    def running(self):
        return self._running

    def _on_lease(self, action, mac, ip):
        if action == "ack":                             # a committed lease
            self.core.log_event(event="dhcp.lease", mac=mac, ip=ip)

    # --- reporting -----------------------------------------------------

    def leases(self):
        return self._pool.leases() if self._pool else []

    def status(self):
        start, end = self._pool_bounds()
        leases = self.leases()
        return {"address": self._cidr, "ip": self._ip, "iface": self._iface,
                "running": self._running, "pool": f"{start}-{end}",
                "mask": _mask_str(self._prefix),
                "dns": self._dns or [self._ip], "lease": self._lease,
                "leases": leases, "count": len(leases), "error": self._error}
