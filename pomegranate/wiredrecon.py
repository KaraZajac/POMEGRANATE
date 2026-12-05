# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Wired recon — the wired sibling of the Wi-Fi survey (`recon`).

On a wired port given the ``target`` role, this listens for the discovery frames
a switch and its neighbours broadcast (LLDP and CDP, parsed by `wired.py`) and
the VLAN tags on the wire, and keeps a live picture: the neighbours (the switch,
its name and model, the port you are on, its management address and native VLAN)
and the VLANs seen. It transmits nothing — it only listens, the way you map a
wired network before touching it.

The picture is pure (fed parsed frames, no sockets), so it is host-tested without
hardware; the capture is an `AF_PACKET` raw socket on the wired port. The
DHCP-learnt network and active reachability are the next wired increment.
"""
import threading
import time

from . import interfaces
from . import roles as roles_mod
from . import sniff
from . import wired
from .module import Module, ModuleError, register


def target_wired(state_dir):
    """the name of the wired (Ethernet) interface holding the ``target`` role,
    or None — the segment under test that wired recon listens on."""
    roles = roles_mod.Roles(state_dir)
    for rec in interfaces.discover():
        if rec["kind"] == interfaces.ETHERNET and \
                roles.of(rec["name"]) == roles_mod.TARGET:
            return rec["name"]
    return None


# --- the live picture (pure) ---------------------------------------------

class Picture:
    """the neighbour and VLAN tables, built from parsed wired frames"""

    def __init__(self):
        self.neighbours = {}        # key -> record
        self.vlans = {}             # vid -> record

    def update(self, data, now=None):
        f = wired.parse_ethernet(data)
        if not f.ok:
            return
        now = int(now if now is not None else time.time())
        for v in f.vlans:
            self._vlan(v["vid"], "tag", now)
        n = wired.neighbour(data)
        if n is None:
            return
        self._neighbour(n, now)
        if n.get("native_vlan"):
            self._vlan(n["native_vlan"], n["proto"] + "-native", now)
        for vid in (n.get("tagged_vlans") or []):
            self._vlan(vid, "tag", now)

    def _neighbour(self, n, now):
        key = f"{n['proto']}:{n['device'] or n['src']}:{n['port']}"
        rec = self.neighbours.get(key)
        if rec is None:
            rec = self.neighbours[key] = {
                "proto": n["proto"], "device": n["device"], "port": n["port"],
                "platform": n.get("platform", ""), "src": n["src"],
                "native_vlan": n.get("native_vlan"), "mgmt": [], "caps": None,
                "vtp_domain": n.get("vtp_domain", ""),
                "first_seen": now, "last_seen": now, "count": 0}
        rec["count"] += 1
        rec["last_seen"] = now
        if n.get("native_vlan") is not None:
            rec["native_vlan"] = n["native_vlan"]
        if n.get("platform"):
            rec["platform"] = n["platform"]
        if n.get("mgmt"):
            rec["mgmt"] = list(n["mgmt"])
        if n.get("caps") is not None:
            rec["caps"] = n["caps"]

    def _vlan(self, vid, source, now):
        rec = self.vlans.get(vid)
        if rec is None:
            rec = self.vlans[vid] = {"vid": vid, "sources": set(),
                                     "first_seen": now, "last_seen": now,
                                     "count": 0}
        rec["sources"].add(source)
        rec["count"] += 1
        rec["last_seen"] = now

    def snapshot(self):
        return {
            "neighbours": [self.neighbours[k] for k in sorted(self.neighbours)],
            "vlans": [{**v, "sources": sorted(v["sources"])}
                      for v in sorted(self.vlans.values(),
                                      key=lambda x: x["vid"])],
        }


# --- the module ----------------------------------------------------------

@register
class WiredRecon(Module):
    NAME = "wired-recon"
    SIDE = "both"
    INTERFACES = ("target",)
    TRANSMITS = False

    def __init__(self, core):
        super().__init__(core)
        self._picture = Picture()
        self._lock = threading.Lock()
        self._thread = None
        self._stop = threading.Event()
        self._sock = None
        self._iface = None
        self._frames = 0
        self._error = None

    def start(self):
        if self.running():
            return
        iface = self._target_iface()
        if not iface:
            raise ModuleError("wired-recon: no target wired port — give an "
                              "Ethernet interface the target role first")
        try:
            self._sock = sniff.open_monitor(iface)   # AF_PACKET raw; no monitor
        except OSError as e:
            raise ModuleError(f"wired-recon: {e}")
        self._iface, self._error, self._frames = iface, None, 0
        self._picture = Picture()
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        t = self._thread
        if t is not None:
            t.join(timeout=2)
        self._thread = None
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def running(self):
        return self._thread is not None and self._thread.is_alive()

    def status(self):
        with self._lock:
            n_nb, n_vl = len(self._picture.neighbours), len(self._picture.vlans)
        return {"listening": self.running(), "iface": self._iface,
                "frames": self._frames, "neighbours": n_nb, "vlans": n_vl,
                "error": self._error}

    def picture(self):
        with self._lock:
            return self._picture.snapshot()

    # --- internals -----------------------------------------------------

    def _target_iface(self):
        return target_wired(self.core.state_dir)

    def _run(self):
        while not self._stop.is_set():
            try:
                data = self._sock.recv(65536)
            except OSError:
                continue                            # a recv timeout; keep going
            if not data:
                continue
            with self._lock:
                self._picture.update(data)
                self._frames += 1
