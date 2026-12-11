# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The probe / SSID pool: the networks clients are asking for.

PineAP's "capture SSIDs to pool" is the intelligence behind a rogue access point —
the names clients probe for are the names worth impersonating. POMEGRANATE's recon
already records each station's probe requests, so the pool is a pure view over
recon's stations: the SSIDs probed, ranked by how many distinct clients want each,
with the clients that asked.

Beaconing the whole pool at once — advertising many SSIDs so the fake networks
appear in nearby devices' lists — is the **`mana` module** (mana.py), which draws
its names from this pool (``pool_ssids``) or an operator list and raises them as a
software AP, scope-gated per SSID. This module stays the host-testable read half:
the pool a Karma/MANA beacon would draw from.
"""


def probe_pool(stations):
    """rank the probed SSIDs over recon's @stations: a list of
    ``{ssid, count, clients}``, most-wanted first (count = distinct clients).
    Pure."""
    by = {}
    for s in stations or []:
        mac = s.get("mac")
        for ssid in (s.get("probes") or []):
            if not ssid:
                continue
            clients = by.setdefault(ssid, set())
            if mac:
                clients.add(mac)
    out = [{"ssid": ssid, "count": len(clients), "clients": sorted(clients)}
           for ssid, clients in by.items()]
    out.sort(key=lambda e: (-e["count"], e["ssid"]))
    return out
