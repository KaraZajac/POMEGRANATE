# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""pomegranated — the POMEGRANATE core service.

The single owner of the device's interfaces and their roles, the engagement
scope, the firewall zones and the API. This increment implements the service
itself, interface discovery, the role model, and the Unix-socket API that
carries them. Everything else in POMEGRANATE is a client of this service.
"""
import argparse
import json
import os
import signal
import socket
import sys
import time

from . import __version__, interfaces
from . import roles as roles_mod
from .api import recv_line, sock_path


class Daemon:
    """the core service: it answers the API, owns the role model"""

    def __init__(self, sock=None, state_dir=roles_mod.DEFAULT_STATE_DIR):
        self.sock = sock or sock_path()
        self.state_dir = state_dir
        self.started = time.time()
        self._srv = None

    # --- request handlers: (self, req) -> reply dict -------------------

    def h_ping(self, req):
        return {"ok": True, "pong": True}

    def h_status(self, req):
        return {"ok": True, "version": __version__, "pid": os.getpid(),
                "uptime": round(time.time() - self.started, 3),
                "sock": self.sock, "state_dir": self.state_dir}

    def h_interfaces(self, req):
        roles = roles_mod.Roles(self.state_dir)
        out = []
        for rec in interfaces.discover():
            rec = dict(rec)
            rec["role"] = roles.of(rec["name"])
            out.append(rec)
        return {"ok": True, "interfaces": out}

    def h_set_role(self, req):
        name, role = req.get("iface"), req.get("role")
        if not name or not role:
            return {"ok": False, "error": "iface and role are required"}
        roles = roles_mod.Roles(self.state_dir)
        try:
            roles.set(name, role)
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        applied = roles_mod.apply(name, roles.of(name))
        return {"ok": True, "iface": name, "role": roles.of(name),
                "applied": applied}

    HANDLERS = {
        "ping": h_ping,
        "status": h_status,
        "interfaces": h_interfaces,
        "set-role": h_set_role,
    }

    def handle(self, req):
        fn = self.HANDLERS.get(req.get("op"))
        if fn is None:
            return {"ok": False, "error": f"unknown op: {req.get('op')!r}"}
        try:
            return fn(self, req)
        except Exception as e:                      # never crash on a request
            return {"ok": False, "error": f"{type(e).__name__}: {e}"}

    # --- serving -------------------------------------------------------

    def serve(self):
        parent = os.path.dirname(self.sock)
        if parent:
            os.makedirs(parent, exist_ok=True)
        try:
            os.unlink(self.sock)                    # a stale socket
        except OSError:
            pass
        srv = socket.socket(socket.AF_UNIX)
        srv.bind(self.sock)
        os.chmod(self.sock, 0o660)
        srv.listen(16)
        self._srv = srv
        self._install_signals()
        sys.stderr.write(f"pomegranated {__version__} listening on "
                         f"{self.sock}\n")
        sys.stderr.flush()
        while self._srv is not None:
            try:
                conn, _ = srv.accept()
            except OSError:
                break                               # a signal closed it
            self._serve_one(conn)
        self._cleanup()

    def _serve_one(self, conn):
        try:
            conn.settimeout(30)
            line = recv_line(conn)
            if not line.strip():
                return
            try:
                req = json.loads(line.decode())
                if not isinstance(req, dict):
                    raise ValueError("request must be a JSON object")
            except ValueError as e:
                resp = {"ok": False, "error": f"bad request: {e}"}
            else:
                resp = self.handle(req)
            conn.sendall((json.dumps(resp) + "\n").encode())
        except OSError:
            pass
        finally:
            conn.close()

    def _install_signals(self):
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, self._on_signal)

    def _on_signal(self, *_):
        srv, self._srv = self._srv, None
        if srv is not None:
            try:
                srv.close()
            except OSError:
                pass

    def _cleanup(self):
        try:
            os.unlink(self.sock)
        except OSError:
            pass


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="pomegranated", description="POMEGRANATE core service")
    ap.add_argument("--sock", default=sock_path(),
                    help="API Unix socket path")
    ap.add_argument("--state-dir", default=roles_mod.DEFAULT_STATE_DIR,
                    help="where role assignments persist")
    ap.add_argument("--version", action="version",
                    version=f"pomegranated {__version__}")
    args = ap.parse_args(argv)
    Daemon(sock=args.sock, state_dir=args.state_dir).serve()
    return 0
