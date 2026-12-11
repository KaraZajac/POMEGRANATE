# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""MANA / Karma responder detection — the pure heuristic manawatch runs.

The blue counterpart to the red ``mana`` module (and to any PineAP-style rogue):
a device impersonating a *pool* of networks betrays itself by beaconing far more
distinct SSIDs than a real access point ever would. A genuine AP (or even a
multi-SSID enterprise controller) advertises a handful of names from its vendor
OUI; a Karma/MANA responder wears a whole probe pool at once.

``analyze(aps)`` groups recon's access-point table by BSSID OUI and flags an OUI
that backs an abnormal number of **distinct** SSIDs. It is **high** confidence
when those BSSIDs are **locally-administered** — a software responder spoofing
MACs, which real hardware's vendor-assigned OUI is not — and **medium** for a
vendor OUI (a large legitimate WLAN can also reach the threshold, so the operator
judges). Pure — a function of the AP table, unit-tested without a radio, as
``apdetect`` is. The locally-administered case is exactly what the red ``mana``
module produces, so the two meet red-against-blue over one airspace.
"""
from . import apdetect

# distinct SSIDs from one OUI that read as "impersonating a pool", not a real AP.
# A handful (2-4) is a normal multi-SSID deployment; this sits above that.
DEFAULT_THRESHOLD = 5


def analyze(aps, threshold=DEFAULT_THRESHOLD):
    """MANA/Karma-responder findings over recon's AP records @aps: an OUI backing
    >= @threshold distinct SSIDs, heaviest first. Each finding is {kind,
    severity, oui, ssids, bssids, count, detail}. Pure."""
    by_oui = {}
    for ap in aps or []:
        bssid, ssid = ap.get("bssid"), ap.get("ssid")
        if not bssid or not ssid:
            continue
        o = apdetect.oui(bssid)
        if o is None:
            continue
        g = by_oui.setdefault(o, {"ssids": set(), "bssids": set(), "laa": True})
        g["ssids"].add(ssid)
        g["bssids"].add(bssid)
        if not apdetect.mac_is_laa(bssid):          # any vendor MAC clears it
            g["laa"] = False

    findings = []
    for o, g in by_oui.items():
        ssids = sorted(g["ssids"])
        if len(ssids) < threshold:
            continue
        laa = g["laa"]
        shown = ", ".join(repr(s) for s in ssids[:6]) + \
            (", …" if len(ssids) > 6 else "")
        findings.append({
            "kind": "mana-responder",
            "severity": "high" if laa else "medium",
            "oui": o, "ssids": ssids, "bssids": sorted(g["bssids"]),
            "count": len(ssids),
            "detail": (f"one device (OUI {o}"
                       f"{', locally-administered' if laa else ''}) beacons "
                       f"{len(ssids)} distinct SSIDs ({shown}) — a Karma/MANA "
                       f"responder impersonating a pool of networks"
                       + ("" if laa else "; a vendor OUI, so possibly a large "
                          "legitimate multi-SSID deployment — confirm")),
        })
    findings.sort(key=lambda f: (-apdetect.SEVERITY[f["severity"]],
                                 -f["count"], f["oui"]))
    return findings
