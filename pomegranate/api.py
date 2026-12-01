# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The core API protocol, and a client for it.

One surface: newline-delimited JSON over a Unix socket, for the panel app and
local tools. A request is one JSON object carrying an ``op`` and its arguments;
the reply is one JSON object carrying ``ok`` (true/false) and, on failure, an
``error``. One request per connection.

The HTTP transport on the management interface (for the web UI), the event
stream for the live recon picture, and the auth token that gates
state-changing calls all come with later M2 increments; they carry these same
requests.
"""
import json
import os
import socket

DEFAULT_SOCK = "/run/pomegranate/api.sock"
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
