# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Deauth-flood detection — the pure heuristic over recon's deauth table.

A deauthentication / disassociation flood is a burst of forged deauth or
disassoc frames aimed at a BSS — broadcast, to knock every client off, or at one
client — to force a reconnect: to shake a 4-way handshake loose for capture, or
to move a victim onto a rogue AP. It is the direct pair of the red `deauth`
module. A healthy network emits these rarely (a client leaving sends one or
two); a flood is many in a few seconds.

recon's survey records the deauth/disassoc frames it hears per BSS over a short
window (``recon.DEAUTH_WINDOW``); `analyze()` thresholds that count into a
finding. It is pure — a function of recon's deauth table — so it is unit-tested
without a radio, as `apdetect` is.

A caveat recon's channel-hopping imposes: a sweep dwells on each channel in
turn, so a flood is *sampled*, and the count is a floor, not the true on-air
rate. A flood is high-rate enough to clear the threshold even when sampled;
pinning recon to the flood's channel (``configure recon --channels N``) sees it
in full.
"""

SEVERITY = {"high": 3, "medium": 2, "low": 1, "info": 0}

# deauth/disassoc frames for one BSS within recon's window that read as a flood.
# recon.DEAUTH_WINDOW is 10 s, so this is ~2/s sustained — far above the stray
# one or two a healthy BSS emits, so a lone client leaving is never a finding.
FLOOD_COUNT = 20


def analyze(deauths):
    """recon's deauth table (a list of per-BSS summaries) -> flood findings,
    the heaviest first. Each summary carries bssid / count / window / broadcast
    / targets / sources (see ``recon.Picture._deauth_table``)."""
    findings = []
    for d in deauths:
        count = d.get("count", 0)
        if count < FLOOD_COUNT:
            continue
        window = d.get("window") or 0
        rate = count / window if window else 0.0
        if d.get("broadcast"):
            target = "broadcast (every client in the BSS)"
        else:
            n = len(d.get("targets") or [])
            target = f"{n} client{'' if n == 1 else 's'}"
        findings.append({
            "kind": "deauth-flood",
            "severity": "high",
            "bssid": d.get("bssid"),
            "count": count,
            "window": window,
            "rate": round(rate, 1),
            "broadcast": bool(d.get("broadcast")),
            "targets": list(d.get("targets") or []),
            "sources": list(d.get("sources") or []),
            "detail": (f"{count} deauth/disassoc frames in {window:.0f}s "
                       f"(~{rate:.0f}/s) at {target}"),
        })
    findings.sort(key=lambda f: (-f["count"], f["bssid"] or ""))
    return findings
