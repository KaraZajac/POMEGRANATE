#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the captive / evil portal (no emulator).

    tests/portal_unit.py

Exercises the portal's pieces without touching a radio: the pure DNS responder
(an A query answered with the portal's IP, AAAA given NODATA, garbage refused),
the sign-in page and the form parser, credential capture (the plaintext to the
on-disk evidence file; only the username and a hash to the log and the API), and
a live loopback round-trip of both servers — a DNS query answered, the page
served, an OS captive probe redirected, and a submitted login captured. Pure,
standard library, under a second.
"""
import hashlib
import http.client
import pathlib
import socket
import struct
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import portal                           # noqa: E402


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

    def __init__(self, state_dir):
        self.state_dir = state_dir
        self.events = []

    def log_event(self, **fields):
        self.events.append(fields)


def dns_query(name, qtype=portal.A_RECORD):
    """a minimal DNS query for @name (ID 0x1234, one question)"""
    q = b"\x12\x34" + b"\x01\x00" + struct.pack("!HHHH", 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    return q + b"\x00" + struct.pack("!HH", qtype, 1)


def http_get(port, path):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("GET", path)
    r = c.getresponse()
    body = r.read().decode("utf-8", "replace")
    c.close()
    return r.status, dict(r.getheaders()), body


def http_post(port, path, form):
    import urllib.parse
    body = urllib.parse.urlencode(form)
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("POST", path, body,
              {"Content-Type": "application/x-www-form-urlencoded"})
    r = c.getresponse()
    out = r.read().decode("utf-8", "replace")
    c.close()
    return r.status, out


def main():
    c = Checks()

    # 1. the DNS responder: an A query is answered with the portal's IP
    resp = portal.dns_response(dns_query("captive.apple.com"), "10.42.0.1")
    q = portal.dns_question(resp)
    ancount = struct.unpack_from("!H", resp, 6)[0]
    rdata = resp[-4:]
    c("an A query is answered with the portal IP (resolve-all)",
      resp is not None and resp[0:2] == b"\x12\x34" and ancount == 1 and
      q and q[0] == "captive.apple.com" and
      rdata == socket.inet_aton("10.42.0.1"), (ancount, rdata))

    # 2. AAAA gets NODATA, so a client falls back to IPv4
    resp6 = portal.dns_response(dns_query("example.com", portal.AAAA_RECORD),
                                "10.42.0.1")
    c("an AAAA query gets NODATA (no answer), falling the client to IPv4",
      resp6 is not None and struct.unpack_from("!H", resp6, 6)[0] == 0, resp6)

    # 3. a short / malformed query is refused, not crashed on
    c("a truncated query is rejected (None), never an exception",
      portal.dns_response(b"\x12\x34\x01", "10.42.0.1") is None and
      portal.dns_question(b"") is None)

    # 4. the question is parsed: name, type, class
    name, qtype, qclass, end = portal.dns_question(dns_query("www.msn.com"))
    c("the question parser reads the name, type and class",
      name == "www.msn.com" and qtype == 1 and qclass == 1, (name, qtype))

    # 5. the sign-in page carries the title, message, and a POST login form
    page = portal.page_html("Acme Guest", "Agree & connect")
    c("the page renders the title/message and a username+password form to "
      "/submit",
      "Acme Guest" in page and "Agree &amp; connect" in page and
      'action="/submit"' in page and 'name="username"' in page and
      'name="password"' in page and "<!doctype html>" in page, page[:80])

    # 5b. the template library: five generic, clean-room lures. Each renders a
    # complete page that posts its fields to /submit, and they differ only in
    # framing and the fields they ask for.
    c("the library has the expected templates",
      set(portal.TEMPLATES) == {"signin", "email", "voucher", "update", "terms"}
      and set(portal.TEMPLATE_LABELS) == set(portal.TEMPLATES))
    for tname in portal.TEMPLATES:
        pg = portal.page_html("T", "M", tname)
        c(f"template {tname!r} renders a complete /submit page",
          "<!doctype html>" in pg and 'action="/submit"' in pg
          and "<button" in pg and "T" in pg and "M" in pg, pg[:60])
    c("template fields differ: voucher asks room+code, not a password",
      'name="room"' in portal.page_html("", "", "voucher")
      and 'name="code"' in portal.page_html("", "", "voucher")
      and 'name="password"' not in portal.page_html("", "", "voucher"))
    c("template email asks an email, update frames an admin login",
      'name="email"' in portal.page_html("", "", "email")
      and "Install update" in portal.page_html("", "", "update"))
    c("template terms carries an agree checkbox",
      'name="agree"' in portal.page_html("", "", "terms"))
    c("an unknown template name falls back to the sign-in page",
      'name="username"' in portal.page_html("", "", "nope"))
    with tempfile.TemporaryDirectory() as td:
        p = portal.Portal(FakeCore(td))
        c("a fresh portal defaults to the sign-in template",
          p._template == "signin")
        p.configure(template="voucher")
        c("configure selects a template and page() renders it",
          p._template == "voucher" and 'name="room"' in p.page())
        try:
            p.configure(template="phishy")
            c("configure rejects an unknown template", False, "no raise")
        except portal.ModuleError as e:
            c("configure rejects an unknown template", "phishy" in str(e))
        st = p.status()
        c("status reports the template and the available library",
          st["template"] == "voucher"
          and {t["name"] for t in st["templates"]} == set(portal.TEMPLATES)
          and all(t.get("label") for t in st["templates"]), st.get("template"))

    # 6. the form parser
    form = portal.parse_form(b"username=alice&password=s3cr3t%21&extra=")
    c("the form parser flattens an urlencoded body",
      form == {"username": "alice", "password": "s3cr3t!", "extra": ""}, form)

    # 7. capture: plaintext to the evidence file; only user + hash elsewhere
    with tempfile.TemporaryDirectory() as td:
        core = FakeCore(td)
        p = portal.Portal(core)
        p.capture_credentials({"username": "alice", "password": "hunter2"},
                              "10.42.0.55")
        capfile = pathlib.Path(td) / "captures" / "portal.jsonl"
        disk = capfile.read_text()
        want = hashlib.sha256(b"alice:hunter2").hexdigest()
        mem = p.captures()
        ev = [e for e in core.events if e.get("event") == "portal.capture"]
        c("the submitted login is captured: plaintext only to the evidence "
          "file, username+hash to the log and the API",
          "hunter2" in disk and len(mem) == 1 and
          mem[0]["username"] == "alice" and mem[0]["hash"] == want and
          "password" not in mem[0] and
          len(ev) == 1 and ev[0]["username"] == "alice" and
          ev[0]["hash"] == want, (mem, ev))

    # 8. what it declares
    d = portal.Portal(FakeCore("/tmp")).describe()
    c("portal declares: red, needs an audit radio, transmits nothing",
      d["side"] == "red" and d["interfaces"] == ["audit"] and
      d["transmits"] is False and d["running"] is False, d)

    # 9. configure validation and the bare-address default
    p = portal.Portal(FakeCore("/tmp"))
    try:
        p.configure(address="not-an-ip")
        bad = False
    except portal.ModuleError:
        bad = True
    p.configure(address="10.9.0.1", title="T")
    c("configure rejects a bad address and defaults a bare IP to /24",
      bad and p._cidr == "10.9.0.1/24" and p._ip == "10.9.0.1" and
      p._title == "T", (p._cidr, p._ip))

    # 10. a live loopback round-trip of both servers
    core = FakeCore(tempfile.mkdtemp())
    p = portal.Portal(core)
    p.configure(address="127.0.0.1/8")
    httpd = portal._PortalHTTP(("127.0.0.1", 0), portal._PortalHandler)
    httpd.module = p
    p._http_port = httpd.server_address[1]              # so portal_url() matches
    import threading
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    dns = portal._DNSServer("127.0.0.1", 0,
                            lambda data: portal.dns_response(data, "127.0.0.1"))
    dns.start()
    try:
        # DNS over the socket
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        s.sendto(dns_query("anything.example"), ("127.0.0.1", dns.port))
        answer = s.recvfrom(2048)[0]
        s.close()
        got_ip = answer[-4:] == socket.inet_aton("127.0.0.1")

        port = p._http_port
        st_root, _, body = http_get(port, "/")
        st_probe, hdr, _ = http_get(port, "/generate_204")   # Android probe
        st_post, _ = http_post(port, "/submit",
                               {"username": "bob", "password": "pw"})
        captured = [e for e in core.events if e.get("event") == "portal.capture"]
        c("live: DNS answers, the page serves, an OS probe is redirected to "
          "the portal, and a POSTed login is captured",
          got_ip and st_root == 200 and 'name="password"' in body and
          st_probe == 302 and
          hdr.get("Location", "").startswith("http://127.0.0.1") and
          st_post == 200 and len(captured) == 1 and
          captured[0]["username"] == "bob",
          (got_ip, st_root, st_probe, hdr.get("Location"), st_post, captured))
    finally:
        httpd.shutdown()
        httpd.server_close()
        dns.stop()

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
