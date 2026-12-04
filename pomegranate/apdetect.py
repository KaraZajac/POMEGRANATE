# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The evil-twin / rogue-AP heuristics apwatch runs over recon's picture.

Pure analysis of the access-point table — no radio, no I/O — so the detection
logic is tested on its own. `analyze(aps)` takes recon's AP records and returns
a list of findings, most-severe first. The signal, in order of confidence:

- **open-twin** (high): one SSID advertised both secured and OPEN. A secured
  network that also appears open is an unprotected twin a client can be lured
  onto — the loudest evil-twin case.
- **evil-twin** (high): one SSID advertised with mismatched security suites
  across BSSIDs (e.g. WPA2 beside WPA3-SAE). A real ESS is consistent; a
  mismatched twin is a downgrade / evil-twin lure.
- **duplicate-ssid** (low / info): one SSID, several BSSIDs, consistent
  security. A multi-AP network, or a cloned twin hiding in one — context, not an
  alarm; raised to `low` when the BSSIDs span more than one vendor OUI.

A hidden (empty) SSID cannot be twinned by name, so it is not grouped. The
locally-administered MAC bit and OUI are exposed as helpers and attributes but
are not alarms on their own (software APs and the emulator use `02:` MACs).
"""

SEVERITY = {"high": 3, "medium": 2, "low": 1, "info": 0}


def _octet0(bssid):
    try:
        return int(bssid.split(":", 1)[0], 16)
    except (ValueError, AttributeError, IndexError):
        return None


def mac_is_laa(bssid):
    """is this a locally-administered MAC (not a vendor-assigned one)? None if
    the BSSID does not parse. A `02:` beacon source is locally administered —
    common and not by itself a tell."""
    o = _octet0(bssid)
    return None if o is None else bool(o & 0x02)


def oui(bssid):
    """the OUI — the first three octets, lowercased — or None if malformed"""
    if not bssid or bssid.count(":") < 5:
        return None
    return bssid[:8].lower()


def _suite_of(ap):
    """the security label to compare twins by: recon's precise suite if it has
    one, else the coarse security string."""
    return ap.get("suite") or ap.get("security")


def _suitemap(group):
    """{security-suite -> sorted BSSIDs advertising it} for a set of APs"""
    out = {}
    for a in group:
        out.setdefault(_suite_of(a) or "?", []).append(a["bssid"])
    return {k: sorted(v) for k, v in out.items()}


def analyze(aps):
    """evil-twin / rogue-AP findings over recon's AP records @aps. Each finding
    is {kind, severity, ssid, bssids, suites, detail}; the list is sorted
    most-severe first. Pure."""
    by_ssid = {}
    for ap in (aps or []):
        ssid = ap.get("ssid")
        if not ssid:                        # hidden SSID: cannot be twinned
            continue
        by_ssid.setdefault(ssid, []).append(ap)

    findings = []
    for ssid, group in by_ssid.items():
        if len(group) < 2:                  # one BSSID: nothing to compare
            continue
        bssids = sorted(a["bssid"] for a in group)
        suites = _suitemap(group)
        secs = {(a.get("security") or "?") for a in group}
        distinct_suites = set(suites)
        has_open = "open" in secs
        has_secured = bool(secs - {"open", "?"})

        if has_open and has_secured:
            open_bssids = sorted(a["bssid"] for a in group
                                 if a.get("security") == "open")
            findings.append({
                "kind": "open-twin", "severity": "high", "ssid": ssid,
                "bssids": bssids, "suites": suites,
                "detail": f"{ssid!r} is advertised both secured and OPEN; the "
                          f"open twin ({', '.join(open_bssids)}) lures clients "
                          f"onto an unprotected access point"})
        elif len(distinct_suites) > 1:
            findings.append({
                "kind": "evil-twin", "severity": "high", "ssid": ssid,
                "bssids": bssids, "suites": suites,
                "detail": f"{ssid!r} is advertised with mismatched security "
                          f"({', '.join(sorted(distinct_suites))}) across "
                          f"{len(bssids)} BSSIDs; a real network is consistent, "
                          f"so a mismatched twin is a downgrade / evil twin"})
        else:
            ouis = {oui(b) for b in bssids if oui(b)}
            multi = len(ouis) > 1
            findings.append({
                "kind": "duplicate-ssid",
                "severity": "low" if multi else "info", "ssid": ssid,
                "bssids": bssids, "suites": suites,
                "detail": f"{ssid!r} is advertised by {len(bssids)} BSSIDs with "
                          f"consistent security ({sorted(secs)[0]}); a multi-AP "
                          f"network, or a cloned twin hiding in one"
                          + (f", across {len(ouis)} vendor OUIs" if multi
                             else "")})

    findings.sort(key=lambda f: (-SEVERITY[f["severity"]], f["ssid"]))
    return findings
