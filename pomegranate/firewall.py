# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The per-role firewall zones.

The core puts each interface in a firewall zone by its role, and realises the
zone policy with nftables (see the firewall section of docs/ARCHITECTURE.md):

    role          zone        meaning
    management -> MGMT        the API and SSH live here
    uplink     -> UPLINK      carries the internet
    audit      -> CLIENTS     a rogue AP's clients attach to the audit radio
    target     -> TARGET      a network under test

The policy is **default drop**, with drops logged. A rogue-AP client reaches
the internet through an uplink (``CLIENTS -> UPLINK``, accepted and NATed), so a
man-in-the-middle flow has a real path out; management is never reachable from a
client or target network (``CLIENTS -> MGMT`` and ``TARGET -> MGMT`` are
dropped). This is defence in depth behind the API's management-only binding:
the API is unreachable from a client or target network whatever else is
misconfigured.

The CLIENTS zone is also admitted to the device's own captive services — DHCP
and DNS (udp 53/67, tcp 53) and the portal's web server (tcp 80) — and its stray
DNS and HTTP are redirected to the device in prerouting, so a client that
ignores the handed-out resolver and gateway still lands on the portal. HTTPS is
left to forward out: there is no certificate to terminate it with. This is the
``land a client`` plumbing for the captive / evil portal (portal.py, dhcp.py).

IPv4 for now (one ``ip`` table); the generated ruleset replaces itself
atomically, so re-applying on a role change never stacks duplicate rules. nft is
driven as root; without it the core reports the firewall unavailable and carries
on (the binding still holds).
"""
import os
import shutil
import subprocess

from . import interfaces
from . import roles as roles_mod

TABLE = "pomegranate"

# the firewall zone each assignable role belongs to (off and unset: no zone)
ZONE_OF = {
    roles_mod.MANAGEMENT: "mgmt",
    roles_mod.UPLINK: "uplink",
    roles_mod.AUDIT: "clients",     # rogue-AP clients attach to the audit radio
    roles_mod.TARGET: "target",
}
ZONES = ("mgmt", "uplink", "clients", "target")

_NFT = None


def nft_path():
    """the ``nft`` binary, searching the usual sbin dirs sudo may drop"""
    global _NFT
    if _NFT is None:
        _NFT = shutil.which("nft") or next(
            (p for p in ("/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft")
             if os.path.exists(p)), "")
    return _NFT or None


def available():
    return nft_path() is not None


def zones_from(state_dir):
    """map each zone to the names of the interfaces currently in it"""
    roles = roles_mod.Roles(state_dir)
    out = {z: [] for z in ZONES}
    for rec in interfaces.discover():
        zone = ZONE_OF.get(roles.of(rec["name"]))
        if zone:
            out[zone].append(rec["name"])
    return out


def _set(ifaces):
    """an nftables interface-name set literal (callers guard against empty)"""
    return "{ " + ", ".join(f'"{n}"' for n in ifaces) + " }"


def ruleset(zones):
    """the nftables ruleset (IPv4) that realises the zone policy for @zones.

    The script replaces our table atomically, so applying it again after a role
    change never stacks duplicate rules. Rules whose zone is empty are omitted,
    so no empty set is ever emitted."""
    mgmt = zones.get("mgmt") or []
    uplink = zones.get("uplink") or []
    clients = zones.get("clients") or []
    target = zones.get("target") or []

    inp = ['iif "lo" accept',
           "ct state established,related accept",
           "ct state invalid drop",
           "ip protocol icmp accept",
           "udp sport 67 udp dport 68 accept"]          # a DHCP lease on uplink
    if mgmt:
        inp.append(f"iifname {_set(mgmt)} accept")       # management: API + SSH
    if clients:
        # a rogue-AP client uses the device as its gateway: DHCP, DNS and the
        # captive portal's web server (so an associated client reaches the
        # portal on the device — but still never management)
        inp.append(f"iifname {_set(clients)} udp dport {{ 53, 67 }} accept")
        inp.append(f"iifname {_set(clients)} tcp dport {{ 53, 80 }} accept")
    inp.append('log prefix "pom-drop-input " drop')

    fwd = ["ct state established,related accept",
           "ct state invalid drop"]
    if clients and uplink:                               # the MITM path out
        fwd.append(f"iifname {_set(clients)} oifname {_set(uplink)} accept")
    src = clients + target
    if src and mgmt:                                     # management isolation
        fwd.append(f"iifname {_set(src)} oifname {_set(mgmt)} "
                   'log prefix "pom-drop-mgmt " drop')
    fwd.append('log prefix "pom-drop-forward " drop')

    # the captive redirect: a client's DNS and HTTP are answered by the device
    # even when it ignores the handed-out resolver and gateway — stray :53 and
    # :80 are bent to the portal on the box, in prerouting, before the forward
    # decision. HTTPS is left alone (no certificate to terminate it with); it
    # forwards out through the uplink like the rest.
    redir = []
    if clients:
        redir.append(f"iifname {_set(clients)} udp dport 53 redirect to :53")
        redir.append(f"iifname {_set(clients)} tcp dport 53 redirect to :53")
        redir.append(f"iifname {_set(clients)} tcp dport 80 redirect to :80")

    nat = []
    if clients and uplink:
        nat.append(f"iifname {_set(clients)} oifname {_set(uplink)} masquerade")

    def chain(name, kind, hook, prio, policy, rules):
        body = "\n".join(f"        {r}" for r in rules)
        return (f"    chain {name} {{\n"
                f"        type {kind} hook {hook} priority {prio}; "
                f"policy {policy};\n{body}\n    }}")

    chains = [chain("input", "filter", "input", 0, "drop", inp),
              chain("forward", "filter", "forward", 0, "drop", fwd)]
    if redir:
        chains.append(chain("prerouting", "nat", "prerouting", "dstnat",
                            "accept", redir))
    if nat:
        chains.append(chain("postrouting", "nat", "postrouting", "srcnat",
                            "accept", nat))

    # add-then-delete makes the recreate below atomic whether or not the table
    # already exists, so a re-apply replaces rather than appends.
    return (f"table ip {TABLE}\ndelete table ip {TABLE}\n\n"
            f"table ip {TABLE} {{\n" + "\n".join(chains) + "\n}\n")


def apply(script):
    """load @script with ``nft -f -`` (as root). Returns {ok, error}."""
    nft = nft_path()
    if not nft:
        return {"ok": False, "error": "nft not found"}
    try:
        p = subprocess.run([nft, "-f", "-"], input=script,
                           capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as e:
        return {"ok": False, "error": str(e)}
    return {"ok": p.returncode == 0, "error": p.stderr.strip() or None}


def flush():
    """remove our table, if present"""
    nft = nft_path()
    if not nft:
        return {"ok": False, "error": "nft not found"}
    p = subprocess.run([nft, "delete", "table", "ip", TABLE],
                       capture_output=True, text=True)
    ok = p.returncode == 0 or "No such file" in p.stderr
    return {"ok": ok, "error": None if ok else p.stderr.strip()}


def current():
    """the live ruleset for our table, or None"""
    nft = nft_path()
    if not nft:
        return None
    p = subprocess.run([nft, "list", "table", "ip", TABLE],
                       capture_output=True, text=True)
    return p.stdout if p.returncode == 0 else None
