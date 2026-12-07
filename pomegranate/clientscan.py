# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Active client recon — an in-scope TCP connect scan of landed clients.

Once clients are on the rogue AP, the operator wants to know what each one
*exposes*: an SSH daemon, an SMB share, a web admin panel, a debug port. This is
the nmap-style sweep, done with the standard library: a TCP connect to a focused
set of common ports, per client, and the ports that answer are the finding.

Unlike the data wall (receive-only) this module **transmits** — it sends packets
to a client — so every target passes the core's one transmit chokepoint
(`authorize_transmit`) before a single connection is opened: there must be an
active engagement that may transmit, and the target IP must be in scope (a `net`
rule). A target the scope refuses is skipped and recorded as refused, never
scanned; a bug here cannot put a probe out of scope. Each result is stamped into
the engagement log and the on-disk evidence file.

The scan itself (`scan_host`) is a pure, testable connect loop; the module wraps
it in a worker thread so the API stays responsive while a sweep runs.
"""
import json
import os
import socket
import threading
import time

from .module import Module, ModuleError, register

# a focused set of ports a client commonly exposes — admin, file-sharing, remote
# access, web. Deliberately small so a sweep is quick; the operator can override.
DEFAULT_PORTS = (21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 554, 587,
                 631, 993, 995, 1723, 3306, 3389, 5900, 8080, 8443)
_PORT_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 139: "netbios", 143: "imap", 443: "https", 445: "smb",
    554: "rtsp", 587: "smtp", 631: "ipp", 993: "imaps", 995: "pop3s",
    1723: "pptp", 3306: "mysql", 3389: "rdp", 5900: "vnc", 8080: "http-alt",
    8443: "https-alt",
}


def port_name(p):
    return _PORT_NAMES.get(p, "")


def scan_host(ip, ports, timeout=0.4, stop=None):
    """TCP-connect @ip on each of @ports; return the sorted list of open ports.
    A connection that completes is open; refused/timed-out is not. @stop(), if
    given, is polled so a long sweep can be cancelled. Pure apart from the
    sockets it opens — no state, so it is directly unit-testable on loopback."""
    found = []
    for p in ports:
        if stop is not None and stop():
            break
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            if s.connect_ex((ip, p)) == 0:
                found.append(p)
        except OSError:
            pass
        finally:
            try:
                s.close()
            except OSError:
                pass
    return found


def _ports_arg(value):
    """parse a ports spec: a comma list of ints, or None for the default set"""
    if value is None:
        return list(DEFAULT_PORTS)
    if isinstance(value, (list, tuple)):
        items = value
    else:
        items = [x for x in str(value).replace(" ", "").split(",") if x]
    out = []
    for x in items:
        try:
            p = int(x)
        except (TypeError, ValueError):
            raise ModuleError(f"clientscan: bad port {x!r}")
        if not 0 < p < 65536:
            raise ModuleError(f"clientscan: port out of range {p}")
        out.append(p)
    return out or list(DEFAULT_PORTS)


@register
class ClientScan(Module):
    NAME = "clientscan"
    SIDE = "red"
    INTERFACES = ()
    TRANSMITS = True

    def __init__(self, core):
        super().__init__(core)
        self._targets = []
        self._ports = list(DEFAULT_PORTS)
        self._timeout = 0.4
        self._results = {}         # ip -> {"state","open","scanned_at"}
        self._running = False
        self._thread = None
        self._stop = threading.Event()
        self._error = None
        self._done = 0

    # --- lifecycle -----------------------------------------------------

    def configure(self, targets=None, ports=None, timeout=None):
        if self._running:
            raise ModuleError("clientscan: configure it before starting it")
        if targets is not None:
            if isinstance(targets, (list, tuple)):
                items = list(targets)
            else:
                items = [t for t in str(targets).replace(" ", "").split(",") if t]
            clean = []
            for ip in items:
                try:
                    socket.inet_aton(ip)
                except OSError:
                    raise ModuleError(f"clientscan: bad target IP {ip!r}")
                clean.append(ip)
            self._targets = clean
        if ports is not None:
            self._ports = _ports_arg(ports)
        if timeout is not None:
            try:
                self._timeout = max(0.05, float(timeout))
            except (TypeError, ValueError):
                raise ModuleError(f"clientscan: bad timeout {timeout!r}")

    def _discover_targets(self):
        """default the targets to the clients the DHCP module has handed leases
        to (the landed clients), when the operator gave none explicitly."""
        mods = getattr(self.core, "_modules", None)
        dhcp = mods.get("dhcp") if isinstance(mods, dict) else None
        if dhcp is None:
            return []
        try:
            return [ls["ip"] for ls in dhcp.leases() if ls.get("ip")]
        except Exception:                                # noqa: BLE001
            return []

    def start(self):
        if self._running:
            return
        targets = self._targets or self._discover_targets()
        if not targets:
            raise ModuleError("clientscan: no targets — give client IPs with "
                              "configure --targets, or land clients via DHCP first")
        self._active_targets = targets
        self._results = {}
        self._done = 0
        self._error = None
        self._stop.clear()
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        try:
            for ip in self._active_targets:
                if self._stop.is_set():
                    break
                ok, why = self.core.authorize_transmit("net", ip, module=self.NAME)
                ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                if not ok:
                    self._results[ip] = {"state": "refused", "reason": why,
                                         "open": [], "scanned_at": ts}
                    self._done += 1
                    continue
                found = scan_host(ip, self._ports, self._timeout,
                                  stop=self._stop.is_set)
                ports = [{"port": p, "service": port_name(p)} for p in found]
                rec = {"state": "scanned", "open": ports, "scanned_at": ts}
                self._results[ip] = rec
                self._done += 1
                self._write_evidence({"ts": ts, "client": ip, "open": ports})
                self.core.log_event(event="clientscan.result", client=ip,
                                    open=len(found),
                                    ports=",".join(str(p) for p in found))
        finally:
            self._running = False

    def _write_evidence(self, rec):
        capdir = os.path.join(self.core.state_dir, "captures")
        try:
            os.makedirs(capdir, exist_ok=True)
            with open(os.path.join(capdir, "clientscan.jsonl"), "a") as f:
                f.write(json.dumps(rec) + "\n")
        except OSError:
            pass

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)
        self._thread = None
        self._running = False

    def running(self):
        return self._running

    # --- reads ---------------------------------------------------------

    def results(self):
        return [{"ip": ip, **r} for ip, r in sorted(self._results.items())]

    def status(self):
        capfile = os.path.join(self.core.state_dir, "captures", "clientscan.jsonl")
        targets = getattr(self, "_active_targets", self._targets)
        done = self._done
        return {
            "running": self._running,
            "targets": list(targets),
            "ports": list(self._ports),
            "timeout": self._timeout,
            "progress": {"done": done, "total": len(targets)},
            "results": self.results(),
            "file": capfile if any(
                r.get("state") == "scanned" for r in self._results.values())
                else None,
            "error": self._error,
        }
