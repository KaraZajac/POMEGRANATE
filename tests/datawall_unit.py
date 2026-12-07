#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the data wall's parsers (no radio, no socket).

    tests/datawall_unit.py

The wall's value and its bugs both live in the packet parsers, so we build real
bytes — Ethernet / IPv4 / TCP / UDP carrying DNS, HTTP and a TLS ClientHello —
and drive them through parse_ipv4 / parse_tcp / parse_udp / http_request /
tls_sni and the whole observe() chain, including the malformed-input paths that
must yield None rather than raise. Then we exercise the module's trust split
directly (_record): the full record with the cookie value and the body goes to
the evidence file, while the live view and the log see only a redacted summary.
Pure, standard library, well under a second.
"""
import json
import pathlib
import struct
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import datawall as dw                   # noqa: E402
from pomegranate import wired                            # noqa: E402


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


class FakeCore:
    def __init__(self, state_dir):
        self.state_dir = state_dir
        self.events = []

    def log_event(self, **fields):
        self.events.append(fields)


# --- packet builders -------------------------------------------------------

def mac(b):
    return bytes(int(x, 16) for x in b.split(":"))


def ip4b(a):
    return bytes(int(x) for x in a.split("."))


def eth(src, dst, payload, ethertype=wired.ETH_IPV4):
    return mac(dst) + mac(src) + struct.pack("!H", ethertype) + payload


def ipv4(proto, src, dst, payload):
    total = 20 + len(payload)
    return (bytes([0x45, 0x00]) + struct.pack("!H", total)
            + b"\x00\x00\x00\x00" + bytes([64, proto]) + b"\x00\x00"
            + ip4b(src) + ip4b(dst) + payload)


def tcp(sport, dport, payload, flags=0x18):
    return (struct.pack("!HH", sport, dport) + b"\x00\x00\x00\x01"
            + b"\x00\x00\x00\x00" + bytes([0x50, flags]) + b"\xff\xff"
            + b"\x00\x00\x00\x00" + payload)


def udp(sport, dport, payload):
    return (struct.pack("!HHH", sport, dport, 8 + len(payload)) + b"\x00\x00"
            + payload)


def dns_query(name, qtype=1):
    q = b"\x12\x34\x01\x00" + struct.pack("!HHHH", 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    return q + b"\x00" + struct.pack("!HH", qtype, 1)


def client_hello(host):
    name = host.encode("idna")
    sni_val = struct.pack("!H", 3 + len(name)) + b"\x00" \
        + struct.pack("!H", len(name)) + name
    sni_ext = b"\x00\x00" + struct.pack("!H", len(sni_val)) + sni_val
    exts = sni_ext
    body = (b"\x03\x03" + b"\x00" * 32            # version + random
            + b"\x00"                             # session id len
            + b"\x00\x02\x00\x2f"                 # cipher suites (len 2, one)
            + b"\x01\x00"                         # compression (len 1, null)
            + struct.pack("!H", len(exts)) + exts)
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def http_get(host, path="/login?u=bob", cookie="SID=abc123", ua="curl/8"):
    lines = [f"GET {path} HTTP/1.1", f"Host: {host}", f"User-Agent: {ua}"]
    if cookie:
        lines.append(f"Cookie: {cookie}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


def http_post(host, body):
    req = (f"POST /submit HTTP/1.1\r\nHost: {host}\r\n"
           f"Content-Length: {len(body)}\r\n\r\n") + body
    return req.encode()


def main():
    c = Checks()

    # --- parse_ipv4 --------------------------------------------------------
    p = dw.parse_ipv4(ipv4(dw.IPPROTO_TCP, "10.0.0.5", "93.1.2.3", b"hello"))
    c("parse_ipv4 reads proto, src, dst and bounds the payload",
      p.ok and p.proto == dw.IPPROTO_TCP and p.src == "10.0.0.5"
      and p.dst == "93.1.2.3" and p.payload == b"hello", f"{p.src}->{p.dst}")
    c("parse_ipv4 rejects a short header", dw.parse_ipv4(b"\x45\x00").ok is False)
    c("parse_ipv4 rejects a non-IPv4 version",
      dw.parse_ipv4(b"\x60" + b"\x00" * 39).ok is False)
    # a total-length that lies long is clamped to the real buffer
    raw = bytearray(ipv4(dw.IPPROTO_UDP, "1.1.1.1", "2.2.2.2", b"ab"))
    struct.pack_into("!H", raw, 2, 9999)
    c("parse_ipv4 clamps a bogus total-length to the buffer",
      dw.parse_ipv4(bytes(raw)).payload == b"ab")

    # --- parse_tcp / parse_udp --------------------------------------------
    t = dw.parse_tcp(tcp(55000, 80, b"body"))
    c("parse_tcp reads ports, flags and the payload after the data offset",
      t and t[0] == 55000 and t[1] == 80 and t[3] == b"body", t)
    c("parse_tcp rejects a short segment", dw.parse_tcp(b"\x00" * 10) is None)
    u = dw.parse_udp(udp(44000, 53, b"q"))
    c("parse_udp reads ports and bounds the payload by its length field",
      u and u[0] == 44000 and u[1] == 53 and u[2] == b"q", u)
    c("parse_udp rejects a short datagram", dw.parse_udp(b"\x00" * 4) is None)

    # --- http_request ------------------------------------------------------
    r = dw.http_request(http_get("site.example"))
    c("http_request pulls method, host, url and the headers that matter",
      r and r["method"] == "GET" and r["host"] == "site.example"
      and r["url"] == "http://site.example/login?u=bob"
      and r["user_agent"] == "curl/8" and r["cookie"] == "SID=abc123", r)
    rp = dw.http_request(http_post("api.example", "user=bob&pw=hunter2"))
    c("http_request keeps a POST body and its length",
      rp and rp["method"] == "POST" and rp["body"] == b"user=bob&pw=hunter2"
      and rp["body_len"] == 19, rp)
    c("http_request returns None for non-HTTP bytes",
      dw.http_request(b"\x16\x03\x01rubbish") is None)
    c("http_request returns None for a bad request line",
      dw.http_request(b"NOTAMETHOD / HTTP/1.1\r\n\r\n") is None)

    # --- tls_sni -----------------------------------------------------------
    c("tls_sni reads the server name from a ClientHello",
      dw.tls_sni(client_hello("mail.example.com")) == "mail.example.com")
    c("tls_sni returns None for a non-handshake record",
      dw.tls_sni(b"\x17\x03\x03\x00\x05hello") is None)
    c("tls_sni returns None on a truncated ClientHello",
      dw.tls_sni(client_hello("x.example")[:30]) is None)

    # --- observe (the whole chain) ----------------------------------------
    dns_frame = eth("aa:bb:cc:00:00:01", "de:ad:be:ef:00:01",
                    ipv4(dw.IPPROTO_UDP, "10.42.0.50", "10.42.0.1",
                         udp(44000, 53, dns_query("tracker.example.net"))))
    o = dw.observe(dns_frame)
    c("observe surfaces a DNS query (client MAC, queried host)",
      o and o["kind"] == "dns" and o["client"] == "aa:bb:cc:00:00:01"
      and o["host"] == "tracker.example.net" and o["client_ip"] == "10.42.0.50",
      o)

    http_frame = eth("aa:bb:cc:00:00:02", "de:ad:be:ef:00:01",
                     ipv4(dw.IPPROTO_TCP, "10.42.0.51", "93.184.216.34",
                          tcp(51000, 80, http_get("news.example"))))
    o = dw.observe(http_frame)
    c("observe surfaces a cleartext HTTP request with its URL",
      o and o["kind"] == "http" and o["url"] == "http://news.example/login?u=bob"
      and o["server"] == "93.184.216.34" and o["cookie"] == "SID=abc123", o)

    tls_frame = eth("aa:bb:cc:00:00:03", "de:ad:be:ef:00:01",
                    ipv4(dw.IPPROTO_TCP, "10.42.0.52", "1.2.3.4",
                         tcp(51001, 443, client_hello("secure.example"))))
    o = dw.observe(tls_frame)
    c("observe surfaces an HTTPS destination by its TLS SNI",
      o and o["kind"] == "tls" and o["host"] == "secure.example", o)

    arp = eth("aa:bb:cc:00:00:04", "ff:ff:ff:ff:ff:ff", b"\x00" * 28,
              ethertype=0x0806)
    c("observe ignores a non-IPv4 frame (ARP)", dw.observe(arp) is None)
    quic = eth("aa:bb:cc:00:00:05", "de:ad:be:ef:00:01",
               ipv4(dw.IPPROTO_UDP, "10.42.0.53", "8.8.8.8",
                    udp(50000, 443, b"\x00" * 20)))
    c("observe ignores UDP that is not a DNS query", dw.observe(quic) is None)

    # --- the trust split (_record): disk vs the live view / log -----------
    with tempfile.TemporaryDirectory() as td:
        m = dw.DataWall(FakeCore(td))
        c("datawall declares: red, needs audit, transmits nothing",
          m.SIDE == "red" and m.INTERFACES == ("audit",)
          and m.TRANSMITS is False and m.describe()["name"] == "datawall")
        m._record(dw.observe(http_frame))                 # a cookie-bearing GET
        m._record(dw.observe(http_post_frame := eth(
            "aa:bb:cc:00:00:02", "de:ad:be:ef:00:01",
            ipv4(dw.IPPROTO_TCP, "10.42.0.51", "93.184.216.34",
                 tcp(51000, 80, http_post("api.example", "pw=hunter2"))))))
        disk = (pathlib.Path(td) / "captures" / "datawall.jsonl").read_text()
        c("the evidence file keeps the plaintext (cookie value, POST body)",
          "SID=abc123" in disk and "pw=hunter2" in disk)
        recent = m.recent(10)
        blob = json.dumps(recent)
        c("the live view redacts: a cookie is a flag, the body a length, no "
          "plaintext",
          "SID=abc123" not in blob and "hunter2" not in blob
          and recent[0]["cookie"] is True and recent[1]["body_len"] == 10)
        st = m.status()
        c("status counts by kind and by client, and points at the evidence file",
          st["total"] == 2 and st["counts"]["http"] == 2 and st["clients"] == 1
          and st["file"].endswith("datawall.jsonl") and st["running"] is False,
          st)
        c("every observation is stamped into the engagement log (summary only)",
          len(m.core.events) == 2
          and all(e["event"] == "datawall.observe" for e in m.core.events)
          and "cookie" not in m.core.events[0])

        # the optional pcap tee is off by default and configurable on
        c("the pcap tee is off by default and status reports it",
          m._pcap is False and m.status()["pcap"] is False
          and m.status()["pcap_packets"] == 0)
        m.configure(pcap="on")
        c("configure --pcap on arms the raw-frame tee",
          m._pcap is True and m.status()["pcap"] is True)
        m.configure(pcap="off")
        c("configure --pcap off disarms it", m._pcap is False)

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
