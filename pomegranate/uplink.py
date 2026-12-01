# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The uplink: internet for a rogue AP's clients, through whichever uplink is up.

A rogue AP's clients reach the internet through an uplink, so a man-in-the-middle
flow has a real path out. The firewall already accepts and masquerades
``CLIENTS -> UPLINK`` (see firewall.py); this module turns on IP forwarding — the
kernel-level half of that path — and arbitrates between the uplinks when there is
more than one, so the preferred, live uplink carries the traffic and the device
fails over when it drops.

Preference is by interface kind: a wired port is preferred over the 5G modem,
which is preferred over a Wi-Fi uplink (the role table in docs/ARCHITECTURE.md).
The core expresses that as a default-route **metric** per uplink — lower is
preferred — so failover is the kernel's own: a route on a down link is not used,
and the next uplink's (higher-metric) route takes over at once, with no daemon in
the loop. The core sets the metrics at startup and on a role change; the live
picture (which uplink carries traffic now) is recomputed on demand.

Acquiring an uplink's address and gateway — DHCP on a wired port, the modem's
own connection for 5G — is the layer above this one; here the core arbitrates
over whatever default routes those put in place. IPv4 for now, to match the
firewall's one ``ip`` table.
"""
import os
import shutil
import subprocess

from . import interfaces
from . import roles as roles_mod

IP_FORWARD = "/proc/sys/net/ipv4/ip_forward"

# preference by interface kind: wired, then 5G, then Wi-Fi, then anything else.
# Lower is preferred; it is the base of the route metric.
KIND_PREF = {
    interfaces.ETHERNET: 100,   # a wired port: preferred when it has a link
    interfaces.WWAN: 200,       # the 5G modem: the failover
    interfaces.WIFI: 300,       # a Wi-Fi uplink, when the radio is not auditing
    interfaces.USB: 400,
}
DEFAULT_PREF = 500

_IP = None


def ip_path():
    """the ``ip`` binary, searching the sbin dirs sudo may drop from PATH"""
    global _IP
    if _IP is None:
        _IP = shutil.which("ip") or next(
            (p for p in ("/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip")
             if os.path.exists(p)), "")
    return _IP or None


def available():
    return ip_path() is not None


def _live(rec):
    """is @rec operationally usable? Admin-up and not operationally down.
    Virtual devices (dummy, some modems) report ``unknown`` — they have no
    carrier concept — and count as live; a down or lower-layer-down link does
    not."""
    return bool(rec.get("up")) and \
        rec.get("operstate", "unknown") in ("up", "unknown")


def rank(records, role_of):
    """the uplink interfaces among @records, ordered most-preferred first, each
    with its kind, liveness and the route metric the core assigns it. Pure: the
    role lookup is passed in, so this is unit-testable without any state. A
    non-live uplink still gets a metric (so its route is ready when it returns);
    liveness only decides which uplink is active and whether to forward."""
    ups = []
    for rec in records:
        if role_of(rec["name"]) != roles_mod.UPLINK:
            continue
        kind = rec.get("kind", interfaces.OTHER)
        ups.append((KIND_PREF.get(kind, DEFAULT_PREF), rec["name"], kind,
                    _live(rec)))
    ups.sort(key=lambda t: (t[0], t[1]))             # by preference, then name
    return [{"name": n, "kind": k, "live": live, "metric": pref + i}
            for i, (pref, n, k, live) in enumerate(ups)]


def plan(ranked):
    """from @ranked: whether to forward, the active uplink, and the metric for
    each uplink. Pure. The active uplink is the most-preferred live one."""
    live = [u for u in ranked if u["live"]]
    return {"forward": bool(live),
            "active": live[0]["name"] if live else None,
            "metrics": {u["name"]: u["metric"] for u in ranked}}


def uplinks(state_dir):
    """the ranked uplinks for the current roles and live interface state"""
    roles = roles_mod.Roles(state_dir)
    return rank(interfaces.discover(), roles.of)


# --- the forwarding switch ------------------------------------------------

def read_forward():
    """net.ipv4.ip_forward now ("0"/"1"), or None if it cannot be read"""
    try:
        with open(IP_FORWARD) as f:
            return f.read().strip()
    except OSError:
        return None


def set_forward(on):
    """set net.ipv4.ip_forward; return True on success"""
    try:
        with open(IP_FORWARD, "w") as f:
            f.write("1\n" if on else "0\n")
        return True
    except OSError:
        return False


# --- the default-route metrics --------------------------------------------

def _run(args, timeout=10):
    ip = ip_path()
    if not ip:
        return None
    try:
        return subprocess.run([ip, *args], capture_output=True, text=True,
                              timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None


def default_routes():
    """the current IPv4 default routes, each as {dev, gateway, metric, raw}"""
    r = _run(["-4", "route", "show", "default"])
    out = []
    if not r or r.returncode != 0:
        return out
    for line in r.stdout.splitlines():
        tok = line.split()
        if not tok or tok[0] != "default":
            continue
        rec = {"raw": line.strip(), "dev": None, "gateway": None,
               "metric": None}
        for key in ("via", "dev", "metric"):
            if key in tok:
                rec["gateway" if key == "via" else key] = tok[tok.index(key)
                                                               + 1]
        out.append(rec)
    return out


def apply_metrics(ranked):
    """give each uplink's default route the metric the core assigns it, so the
    preferred live uplink wins and the kernel fails over on its own. Only routes
    that already exist (put there by DHCP or the modem) are touched; an uplink
    with no default route yet is left to that layer. Returns the routes changed.

    The re-metriced route is added before the old one is removed, so a failed
    add never leaves the uplink with no default route. (A plain ``route
    replace`` keys on the metric, so it would add a second default rather than
    re-prioritise this one.)"""
    want = {u["name"]: u["metric"] for u in ranked}
    changed = []
    for rt in default_routes():                      # a snapshot; safe to edit
        dev, metric = rt["dev"], want.get(rt["dev"])
        if dev is None or metric is None or rt["metric"] == str(metric):
            continue
        via = ["via", rt["gateway"]] if rt["gateway"] else []
        add = _run(["-4", "route", "add", "default", *via, "dev", dev,
                    "metric", str(metric)])
        added = bool(add and add.returncode == 0)
        if added:
            dele = ["-4", "route", "del", "default", *via, "dev", dev]
            if rt["metric"] is not None:
                dele += ["metric", rt["metric"]]
            _run(dele)
        changed.append({"dev": dev, "from": rt["metric"], "metric": metric,
                        "ok": added,
                        "error": (add.stderr.strip()
                                  if add and not added else None)})
    return changed


def selected_dev(probe="1.1.1.1"):
    """the interface the kernel would route @probe out of now, or None — the
    live egress, reflecting failover (a route on a down link is skipped)."""
    r = _run(["-4", "route", "get", probe])
    if r and r.returncode == 0:
        tok = r.stdout.split()
        if "dev" in tok:
            return tok[tok.index("dev") + 1]
    return None


def report(state_dir):
    """the live uplink picture: the ranked uplinks, whether forwarding is on,
    the core's active choice, and the interface the kernel egresses now."""
    ranked = uplinks(state_dir)
    p = plan(ranked)
    fwd = read_forward()
    return {"available": available(), "uplinks": ranked, "active": p["active"],
            "forward": fwd == "1", "forward_raw": fwd,
            "selected": selected_dev(), "routes": default_routes()}
