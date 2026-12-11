# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The engagement report: the client deliverable, built from the evidence trail.

An assessment's output is its write-up, and POMEGRANATE builds it from the log
rather than from memory (docs/ENGAGEMENT.md): the authorization reference and
scope on the cover, a timeline of what was done from the append-only log, a short
summary, and the captures by content hash — never the plaintext.

This module is **pure**: it takes the engagement, its log and the captures as
data and returns a structured report plus a Markdown rendering. The core gathers
the inputs (``daemon.h_engagement_report``) and every client — the web UI,
``pomctl`` — asks for it over the one API, so each client's report is identical.
No wall-clock or I/O here: the caller passes ``generated`` and ``version`` in, so
the builder is deterministic and host-testable.
"""

SCOPE_KINDS = ("ssid", "bssid", "client", "net", "channel")

# log event keys that are purely structural noise on a client-facing timeline
_TIMELINE_SKIP = frozenset()

# the fields that carry no information for a reader, dropped from each detail
_DETAIL_DROP = frozenset({"ts", "mono", "pos", "event"})


def _short(value):
    """shorten a content hash for display; leave everything else as-is"""
    if isinstance(value, str) and len(value) >= 40 and all(
            ch in "0123456789abcdef" for ch in value.lower()):
        return value[:16]
    return value


def _detail(entry):
    """a compact ``k=v`` detail string for a log entry's salient fields"""
    parts = []
    for k, v in entry.items():
        if k in _DETAIL_DROP or v is None:
            continue
        if k == "hash":
            v = _short(v)
        parts.append(f"{k}={v}")
    return ", ".join(parts)


def _timeline(log):
    out = []
    for e in log:
        if e.get("event") in _TIMELINE_SKIP:
            continue
        out.append({"ts": e.get("ts", ""), "event": e.get("event", "?"),
                    "detail": _detail(e)})
    return out


def _capture_counts(handshakes):
    hs = sum(1 for c in handshakes if c.get("kind") == "handshake")
    pm = sum(1 for c in handshakes if c.get("kind") == "pmkid")
    return hs, pm


def build(engagement, log, captures, version="", generated="", location=None):
    """assemble the structured report. @engagement is ``Engagement.to_dict()``
    (optionally with ``can_transmit``) or None; @log is the list of log entries;
    @captures is ``{"handshakes": [...], "portal": [...], "eap": [...]}`` as the
    capture / portal / eviltwin modules return. Pure — returns a dict."""
    log = log or []
    handshakes = (captures or {}).get("handshakes") or []
    portal = (captures or {}).get("portal") or []
    eap = (captures or {}).get("eap") or []
    hs, pm = _capture_counts(handshakes)

    eng = engagement or {}
    scope = eng.get("scope") or {}
    allow = {k: list((scope.get("allow") or {}).get(k, [])) for k in SCOPE_KINDS}
    deny = {k: list((scope.get("deny") or {}).get(k, [])) for k in SCOPE_KINDS}

    return {
        "generated": generated,
        "version": version,
        "location": location,
        "engagement": {
            "id": eng.get("id", ""), "name": eng.get("name", ""),
            "operator": eng.get("operator", ""), "client": eng.get("client", ""),
            "authorization": eng.get("authorization", ""),
            "opened": eng.get("opened"), "ends": eng.get("ends"),
            "can_transmit": eng.get("can_transmit"),
            "affirmation": eng.get("affirmation"),
        },
        "scope": {"allow": allow, "deny": deny,
                  "has_allow": any(allow[k] for k in SCOPE_KINDS)},
        "summary": {
            "events": len(log),
            "transmits_authorized": sum(
                1 for e in log if e.get("event") == "transmit.authorized"),
            "captures": {"handshakes": hs, "pmkids": pm,
                         "portal": len(portal), "eap": len(eap)},
        },
        "timeline": _timeline(log),
        "captures": {
            "handshakes": [{"kind": c.get("kind", "?"),
                            "network": c.get("essid") or c.get("ap") or "?",
                            "hash": c.get("hash", "")} for c in handshakes],
            "portal": [{"username": c.get("username", "?"),
                        "client": c.get("client", ""),
                        "hash": c.get("hash", "")} for c in portal],
            "eap": [{"username": c.get("username", "?"),
                     "network": c.get("essid", ""),
                     "hash": c.get("hash", "")} for c in eap],
        },
    }


# --- Markdown rendering (the downloadable deliverable) --------------------

def _safe(s):
    """neutralize an air-/client-sourced value for the report.

    SSIDs and submitted usernames are attacker-controlled and reach the report
    (the timeline details, the capture tables). Two things must not happen: a
    crafted value must not forge a line or break a table row (the report is read
    as plain text too — a raw newline in an SSID would split a timeline entry),
    and it must not inject active content when the downloaded `.md` is rendered
    to HTML or PDF for the client. So drop control characters and escape the
    Markdown / HTML metacharacters. The web UI already renders every value with
    textContent; this protects the deliverable everywhere else."""
    s = "".join(c if (0x20 <= ord(c) < 0x7f) or ord(c) > 0xa0 else " "
                for c in str(s))
    for a, b in (("\\", "\\\\"), ("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"),
                 ("|", "\\|"), ("`", "\\`")):
        s = s.replace(a, b)
    return s


def _scope_lines(side):
    lines = []
    for k in SCOPE_KINDS:
        if side.get(k):
            lines.append(f"- **{k}:** " + ", ".join(f"`{v}`" for v in side[k]))
    return lines


def _table(headers, rows):
    out = ["| " + " | ".join(headers) + " |",
           "| " + " | ".join("---" for _ in headers) + " |"]
    for r in rows:
        out.append("| " + " | ".join(_safe(c) for c in r) + " |")
    return out


def to_markdown(report):
    """render @report (from build) as a Markdown client report"""
    e = report["engagement"]
    s = report["summary"]
    L = ["# POMEGRANATE engagement report", ""]
    L.append(f"**Engagement:** {e['name'] or '—'}"
             + (f" (`{e['id']}`)" if e["id"] else ""))
    if e["client"]:
        L.append(f"**Client:** {e['client']}")
    if e["operator"]:
        L.append(f"**Operator:** {e['operator']}")
    L.append(f"**Authorization:** {e['authorization'] or '— (none recorded)'}")
    aff = e.get("affirmation")
    if aff:
        L.append(f"**Authorization affirmed:** {aff.get('operator') or '—'} "
                 f"at {aff.get('at')} (terms v{aff.get('terms_version')})")
    L.append(f"**Opened:** {e['opened'] or '—'}  ·  "
             f"**Ends:** {e['ends'] or '—'}")
    if e["can_transmit"] is not None:
        L.append(f"**May transmit:** {'yes' if e['can_transmit'] else 'no'}")
    L.append(f"**Generated:** {report['generated'] or '—'}  ·  "
             f"core {report['version'] or '?'}")
    loc = report.get("location")
    if loc:
        label = f" [{loc['label']}]" if loc.get("label") else ""
        L.append(f"**Site / position:** {loc['lat']:.6f}, {loc['lon']:.6f} "
                 f"({loc.get('source', '?')}){label}")
    L.append("")

    L.append("## Scope")
    sc = report["scope"]
    if not sc["has_allow"]:
        L.append("_Allow-list empty — nothing was in scope (fail-closed)._")
    else:
        L.append("**Allow**")
        L += _scope_lines(sc["allow"]) or ["- _(none)_"]
    deny_lines = _scope_lines(sc["deny"])
    if deny_lines:
        L.append("")
        L.append("**Deny**")
        L += deny_lines
    L.append("")

    cc = s["captures"]
    L.append("## Summary")
    L.append(f"- Log events: {s['events']}")
    L.append(f"- Transmits authorized: {s['transmits_authorized']}")
    L.append(f"- Captures: {cc['handshakes']} handshakes, {cc['pmkids']} PMKIDs, "
             f"{cc['portal']} portal logins, {cc['eap']} EAP credentials")
    L.append("")

    L.append("## Timeline")
    if report["timeline"]:
        for t in report["timeline"]:
            detail = f" — {_safe(t['detail'])}" if t["detail"] else ""
            L.append(f"- `{t['ts']}` **{t['event']}**{detail}")
    else:
        L.append("_No events logged._")
    L.append("")

    caps = report["captures"]
    L.append("## Captures")
    L.append("_By content hash; plaintext credentials are kept as on-device "
             "evidence only._")
    L.append("")
    if caps["handshakes"]:
        L.append("### Handshakes / PMKIDs")
        L += _table(["Kind", "Network", "Hash"],
                    [[c["kind"], c["network"], _short(c["hash"])]
                     for c in caps["handshakes"]])
        L.append("")
    if caps["portal"]:
        L.append("### Captive-portal logins")
        L += _table(["Username", "Client", "Hash"],
                    [[c["username"], c["client"], _short(c["hash"])]
                     for c in caps["portal"]])
        L.append("")
    if caps["eap"]:
        L.append("### Enterprise (EAP) credentials")
        L += _table(["Username", "Network", "Hash"],
                    [[c["username"], c["network"], _short(c["hash"])]
                     for c in caps["eap"]])
        L.append("")
    if not (caps["handshakes"] or caps["portal"] or caps["eap"]):
        L.append("_No captures._")
        L.append("")

    L.append("---")
    L.append("Authorized testing only. This report is built from the engagement's "
             "append-only log.")
    return "\n".join(L) + "\n"
