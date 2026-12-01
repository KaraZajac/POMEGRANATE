# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The core API protocol, and clients for it.

One surface, two transports. A request is one JSON object carrying an ``op`` and
its arguments; the reply is one JSON object carrying ``ok`` (true/false) and, on
failure, an ``error``.

- A Unix socket (``Client``) for the panel app and local tools: one request per
  connection, and the peer is trusted by the socket's permissions.
- HTTP (``HTTPClient``), which the core binds to the management interface only,
  for the web UI and remote tools: a ``POST /api`` with the same JSON request.
  A state-changing call must carry the first-run token as an ``Authorization:
  Bearer <token>`` header; read-only calls need not.

The event stream for the live recon picture comes with a later increment; it
carries these same requests.
"""
import http.client
import json
import os
import socket

DEFAULT_SOCK = "/run/pomegranate/api.sock"
DEFAULT_HTTP_PORT = 8730        # the HTTP transport, on management addresses
_MAX = 1 << 20          # a sane cap on one request or reply


def sock_path():
    """the API socket path: $POMEGRANATE_SOCK, or the default"""
    return os.environ.get("POMEGRANATE_SOCK", DEFAULT_SOCK)


def recv_line(sock):
    """read one newline-terminated message (or until EOF) from @sock"""
    buf = b""
    while b"\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
        if len(buf) > _MAX:
            raise ValueError("message too long")
    return buf


class Client:
    """a client of pomegranated's Unix-socket API"""

    def __init__(self, path=None, timeout=30):
        self.path = path or sock_path()
        self.timeout = timeout

    def call(self, op, **args):
        """send request @op with @args; return the reply dict. Raises OSError
        if the service cannot be reached."""
        req = dict(args)
        req["op"] = op
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(self.timeout)
        try:
            s.connect(self.path)
            s.sendall((json.dumps(req) + "\n").encode())
            s.shutdown(socket.SHUT_WR)
            line = recv_line(s)
        finally:
            s.close()
        if not line.strip():
            raise ConnectionError("no response from pomegranated")
        return json.loads(line.decode())


def parse_http(target, default_port=DEFAULT_HTTP_PORT):
    """split a ``host`` or ``host:port`` string into ``(host, port)``"""
    if ":" in target:
        host, _, port = target.rpartition(":")
        return host, int(port)
    return target, default_port


class HTTPClient:
    """a client of pomegranated's HTTP transport (on the management interface).

    Mirrors ``Client``: ``call(op, **args)`` returns the reply dict and raises
    ``OSError`` when the service cannot be reached. A ``token`` authorizes
    state-changing calls; read-only calls do not need one."""

    def __init__(self, host, port=DEFAULT_HTTP_PORT, token=None, timeout=30):
        self.host = host
        self.port = int(port)
        self.token = token
        self.timeout = timeout

    def call(self, op, **args):
        req = dict(args)
        req["op"] = op
        body = json.dumps(req).encode()
        headers = {"Content-Type": "application/json",
                   "Content-Length": str(len(body))}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        conn = http.client.HTTPConnection(self.host, self.port,
                                          timeout=self.timeout)
        try:
            conn.request("POST", "/api", body, headers)
            data = conn.getresponse().read()
        finally:
            conn.close()
        if not data.strip():
            raise ConnectionError("no response from pomegranated")
        return json.loads(data.decode())
