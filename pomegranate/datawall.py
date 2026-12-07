# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The data wall — what a landed client is actually doing, in the clear.

Once a client associates to the rogue AP and is NAT'd out through the uplink,
its traffic crosses the AP interface as plain Ethernet. This module listens
there (receive-only, it transmits nothing) and surfaces the cleartext a client
leaks just by browsing: the domains it looks up (DNS), the sites it reaches even
over HTTPS (the TLS ClientHello's SNI), and — for plain HTTP — the full URL, the
method, the User-Agent, whether a session cookie rode along, and the first bytes
of a POST body. It is the Wi-Fi Pineapple's marquee view, done clean-room on
POMEGRANATE's own parsers.

Like the rest of the platform the capture is split by trust: the full record,
cookie values and POST-body preview included, goes only to the on-disk evidence
file (`<state>/captures/datawall.jsonl`); the live API and the engagement log get
a redacted summary — the domain, the URL, the method, a *flag* that a cookie or
an Authorization header was present, and the body's length, never their contents.

The parsers are pure and bounds-checked, as in `dot11.py` / `wired.py`: a short
or malformed packet yields None, never an exception. The L2 header is read by the
existing `wired.parse_ethernet`; DNS question names by `portal.dns_question`. The
socket and the reader thread (Linux `AF_PACKET`, root) only wrap them.
"""
import json
import os
import socket
import struct
import threading
import time
from collections import deque

from . import pcap, portal, wired
from .module import Module, ModuleError, audit_wifi, register

ETH_P_ALL = 3
IPPROTO_TCP = 6
IPPROTO_UDP = 17
_HTTP_METHODS = (b"GET", b"POST", b"PUT", b"DELETE", b"HEAD", b"OPTIONS",
                 b"PATCH", b"CONNECT", b"TRACE")
_RECENT = 250              # how many observations the live view keeps in memory
_BODY_PREVIEW = 256        # bytes of a POST body kept as evidence


# --- pure L3 / L4 parsers --------------------------------------------------

class IPv4:
    __slots__ = ("ok", "proto", "src", "dst", "payload")

    def __init__(self):
        self.ok = False
        self.proto = None
        self.src = self.dst = ""
        self.payload = b""


def _ip(b):
    return ".".join(str(x) for x in b)


def parse_ipv4(data):
    """parse an IPv4 header; return an IPv4 whose payload is the L4 bytes bounded
    by the header's total-length field. `ok` is false on anything that is not a
    well-formed IPv4 header."""
    p = IPv4()
    if data is None or len(data) < 20 or (data[0] >> 4) != 4:
        return p
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20 or len(data) < ihl:
        return p
    total = struct.unpack_from("!H", data, 2)[0]
    end = total if 20 <= total <= len(data) else len(data)
    p.proto = data[9]
    p.src, p.dst = _ip(data[12:16]), _ip(data[16:20])
    p.payload = data[ihl:end]
    p.ok = True
    return p


def parse_tcp(data):
    """(sport, dport, flags, payload) of a TCP segment, or None"""
    if data is None or len(data) < 20:
        return None
    sport, dport = struct.unpack_from("!HH", data, 0)
    off = (data[12] >> 4) * 4
    if off < 20 or len(data) < off:
        return None
    return sport, dport, data[13], data[off:]


def parse_udp(data):
    """(sport, dport, payload) of a UDP datagram, or None"""
    if data is None or len(data) < 8:
        return None
    sport, dport = struct.unpack_from("!HH", data, 0)
    length = struct.unpack_from("!H", data, 4)[0]
    end = length if 8 <= length <= len(data) else len(data)
    return sport, dport, data[8:end]


def http_request(payload):
    """if @payload begins an HTTP/1.x request, pull out the fields the wall shows
    (method, host, path, and the headers that matter); else None. Best-effort on
    a single segment — what is in these bytes is what we read."""
    if not payload or b" " not in payload[:16]:
        return None
    head = payload.split(b"\r\n\r\n", 1)
    line0, _, rest = head[0].partition(b"\r\n")
    parts = line0.split(b" ")
    if len(parts) != 3 or parts[0] not in _HTTP_METHODS \
            or not parts[2].startswith(b"HTTP/1."):
        return None
    method = parts[0].decode()
    path = parts[1].decode("latin-1", "replace")
    hdrs = {}
    for ln in rest.split(b"\r\n"):
        k, sep, v = ln.partition(b":")
        if sep:
            hdrs[k.strip().lower().decode("latin-1", "replace")] = \
                v.strip().decode("latin-1", "replace")
    host = hdrs.get("host", "")
    body = head[1] if len(head) == 2 else b""
    return {
        "method": method, "host": host, "path": path,
        "url": ("http://" + host + path) if host else path,
        "user_agent": hdrs.get("user-agent", ""),
        "referer": hdrs.get("referer", ""),
        "cookie": hdrs.get("cookie", ""),
        "authorization": hdrs.get("authorization", ""),
        "body": body[:_BODY_PREVIEW],
        "body_len": len(body),
    }


def tls_sni(payload):
    """the server name from a TLS ClientHello's SNI extension (so an HTTPS
    destination shows up by hostname), or None. Fully bounds-checked."""
    b = payload
    # TLS record: type 22 (handshake), then version, then length
    if len(b) < 43 or b[0] != 0x16 or b[5] != 0x01:
        return None
    try:
        # skip: record hdr(5) + handshake type(1)+len(3) + version(2) + random(32)
        i = 43
        sid = b[i]
        i += 1 + sid                                 # session id
        cs = struct.unpack_from("!H", b, i)[0]
        i += 2 + cs                                  # cipher suites
        cm = b[i]
        i += 1 + cm                                  # compression methods
        ext_total = struct.unpack_from("!H", b, i)[0]
        i += 2
        end = min(len(b), i + ext_total)
        while i + 4 <= end:
            etype, elen = struct.unpack_from("!HH", b, i)
            i += 4
            if etype == 0x0000:                      # server_name
                # server_name_list len(2), name type(1), name len(2), name
                nlen = struct.unpack_from("!H", b, i + 3)[0]
                name = b[i + 5:i + 5 + nlen]
                # SNI host_name is ASCII on the wire (an IDN is its xn-- form)
                return name.decode("ascii", "replace") if name else None
            i += elen
    except (struct.error, IndexError, UnicodeError):
        return None
    return None


def observe(frame):
    """turn one captured Ethernet frame into a normalized observation dict, or
    None if it carries nothing the wall reports. The request-bearing direction is
    the client's, so the client is the source MAC and the destination IP is the
    server it is reaching."""
    eth = wired.parse_ethernet(frame)
    if not eth.ok or eth.ethertype != wired.ETH_IPV4:
        return None
    ip = parse_ipv4(eth.payload)
    if not ip.ok:
        return None
    base = {"client": eth.src, "client_ip": ip.src, "server": ip.dst}
    if ip.proto == IPPROTO_UDP:
        u = parse_udp(ip.payload)
        if u and u[1] == 53:                         # a query to a resolver
            q = portal.dns_question(u[2])
            if q:
                return {**base, "kind": "dns", "host": q[0], "qtype": q[1]}
        return None
    if ip.proto == IPPROTO_TCP:
        t = parse_tcp(ip.payload)
        if not t:
            return None
        _, dport, _, data = t
        if dport == 443 or dport == 8443:
            sni = tls_sni(data)
            if sni:
                return {**base, "kind": "tls", "host": sni}
            return None
        req = http_request(data)
        if req:
            return {**base, "kind": "http", **req}
    return None


def _redact(obs):
    """the summary the live API and the log may see: domains and the URL, but a
    cookie / Authorization reduced to a present-or-not flag and a body to its
    length — never their contents (those stay in the evidence file)."""
    out = {k: obs[k] for k in ("ts", "kind", "client", "client_ip", "server",
                               "host", "qtype", "method", "url", "path",
                               "user_agent", "referer") if k in obs}
    if "cookie" in obs:
        out["cookie"] = bool(obs.get("cookie"))
    if "authorization" in obs:
        out["authorization"] = bool(obs.get("authorization"))
    if "body_len" in obs:
        out["body_len"] = obs.get("body_len", 0)
    return out


# --- the module ------------------------------------------------------------

@register
class DataWall(Module):
    NAME = "datawall"
    SIDE = "red"
    INTERFACES = ("audit",)
    TRANSMITS = False

    def __init__(self, core):
        super().__init__(core)
        self._iface = None
        self._sock = None
        self._thread = None
        self._running = False
        self._stop = threading.Event()
        self._error = None
        self._recent = deque(maxlen=_RECENT)
        self._counts = {"dns": 0, "http": 0, "tls": 0}
        self._clients = {}             # client MAC -> observation count
        self._total = 0
        self._pcap = False             # also tee raw frames to a .pcap?
        self._pcap_writer = None

    # --- lifecycle -----------------------------------------------------

    def configure(self, iface=None, pcap=None):
        if self._running:
            raise ModuleError("datawall: configure it before starting it")
        if iface is not None:
            self._iface = str(iface)
        if pcap is not None:
            self._pcap = (pcap.lower() not in ("0", "false", "no", "off")
                          if isinstance(pcap, str) else bool(pcap))

    def start(self):
        if self._running:
            return
        iface = self._iface or audit_wifi(self.core.state_dir)
        if not iface:
            raise ModuleError("datawall: no audit radio — give a Wi-Fi interface "
                              "the audit role first (the wall watches the AP the "
                              "rogue AP / portal runs on)")
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                              socket.htons(ETH_P_ALL))
            s.bind((iface, 0))
            s.settimeout(0.5)
        except OSError as e:
            raise ModuleError(f"datawall: cannot watch {iface}: {e}")
        self._iface = iface
        self._sock = s
        self._pcap_writer = None
        self._error = None
        if self._pcap:
            capdir = os.path.join(self.core.state_dir, "captures")
            try:
                os.makedirs(capdir, exist_ok=True)
                self._pcap_writer = pcap.Writer(
                    os.path.join(capdir, "datawall.pcap"))
            except OSError as e:
                self._error = f"pcap: {e}"       # capture still runs without it
        self._stop.clear()
        self._thread = threading.Thread(target=self._reader, daemon=True)
        self._running = True
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._pcap_writer is not None:
            self._pcap_writer.close()
        self._sock = None
        self._thread = None
        self._running = False

    def running(self):
        return self._running

    # --- the reader thread ---------------------------------------------

    def _reader(self):
        while not self._stop.is_set():
            try:
                pkt = self._sock.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                break
            if self._pcap_writer is not None:        # tee the raw frame to .pcap
                try:
                    self._pcap_writer.write(pkt)
                except (OSError, ValueError):
                    pass
            try:
                obs = observe(pkt)
            except Exception:                        # noqa: BLE001 — never die
                obs = None
            if obs:
                self._record(obs)

    def _record(self, obs):
        obs["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self._total += 1
        self._counts[obs["kind"]] = self._counts.get(obs["kind"], 0) + 1
        self._clients[obs["client"]] = self._clients.get(obs["client"], 0) + 1
        red = _redact(obs)
        self._recent.append(red)
        # the full record (cookie value, body preview) goes only to disk
        capdir = os.path.join(self.core.state_dir, "captures")
        try:
            os.makedirs(capdir, exist_ok=True)
            ev = dict(obs)
            if isinstance(ev.get("body"), (bytes, bytearray)):
                ev["body"] = ev["body"].decode("latin-1", "replace")
            with open(os.path.join(capdir, "datawall.jsonl"), "a") as f:
                f.write(json.dumps(ev) + "\n")
        except OSError:
            pass
        self.core.log_event(event="datawall.observe", kind=obs["kind"],
                            client=obs["client"], host=obs.get("host", ""))

    # --- reads ---------------------------------------------------------

    def recent(self, limit=50):
        items = list(self._recent)
        return items[-int(limit):] if limit else items

    def status(self):
        capfile = os.path.join(self.core.state_dir, "captures", "datawall.jsonl")
        w = self._pcap_writer
        return {
            "iface": self._iface, "running": self._running,
            "total": self._total, "counts": dict(self._counts),
            "clients": len(self._clients),
            "recent": self.recent(50),
            "file": capfile if self._total else None,
            "pcap": self._pcap,
            "pcap_file": w.path if w is not None else None,
            "pcap_packets": w.packets if w is not None else 0,
            "error": self._error,
        }
