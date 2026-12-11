#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the engagement report builder (no emulator).

    tests/report_unit.py

report.build is pure — engagement + log + captures in, a structured report out —
and report.to_markdown renders it as the client deliverable. These checks cover
the cover fields, the scope, the summary counts, the timeline, the capture
mapping, hash shortening, Markdown table escaping, and the empty-engagement case.
Standard library only; well under a second.
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import report                        # noqa: E402

H = "0123456789abcdef" * 4                            # a 64-hex content hash


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


def sample():
    eng = {"id": "2026-12-04-acme-hq-7f3a", "name": "Acme HQ",
           "operator": "kara", "client": "ACME Corp",
           "authorization": "SOW-2026-114", "opened": "2026-12-04T09:00:00Z",
           "ends": None, "can_transmit": True,
           "scope": {"allow": {"ssid": ["ACME-*"], "net": ["10.10.0.0/24"]},
                     "deny": {"ssid": ["ACME-Guest"]}}}
    log = [
        {"ts": "t1", "mono": 1, "pos": None, "event": "engagement.opened",
         "name": "Acme HQ", "authorization": "SOW-2026-114"},
        {"ts": "t2", "mono": 2, "pos": None, "event": "scope.add",
         "list": "allow", "kind": "ssid", "value": "ACME-*"},
        {"ts": "t3", "mono": 3, "pos": None, "event": "transmit.authorized",
         "module": "rogueap", "kind": "ssid", "value": "ACME-*"},
        {"ts": "t4", "mono": 4, "pos": None, "event": "portal.capture",
         "client": "10.42.0.5", "username": "alice", "hash": H},
    ]
    captures = {
        "handshakes": [
            {"kind": "handshake", "essid": "ACME-Corp", "hash": H, "line": "x"},
            {"kind": "pmkid", "ap": "02:66:77:88:99:aa", "essid": "", "hash": H}],
        "portal": [{"client": "10.42.0.5", "username": "alice", "hash": H}],
        "eap": [{"username": "ACME|evil", "essid": "ACME-Secure", "hash": H}],
    }
    return eng, log, captures


def main():
    c = Checks()
    eng, log, captures = sample()
    r = report.build(eng, log, captures, version="0.9.0", generated="2026-12-04T12:00:00Z")

    # 1. the cover carries the identity and the authorization reference
    e = r["engagement"]
    c("the cover carries the engagement identity and authorization",
      e["name"] == "Acme HQ" and e["client"] == "ACME Corp"
      and e["authorization"] == "SOW-2026-114" and e["can_transmit"] is True
      and r["version"] == "0.9.0" and r["generated"] == "2026-12-04T12:00:00Z",
      f"cover={e}")

    # 2. the scope is carried in full, with has_allow
    sc = r["scope"]
    c("the scope allow/deny lists are carried",
      sc["allow"]["ssid"] == ["ACME-*"] and sc["allow"]["net"] == ["10.10.0.0/24"]
      and sc["deny"]["ssid"] == ["ACME-Guest"] and sc["has_allow"] is True,
      f"scope={sc}")

    # 3. the summary counts events, transmits, and captures by type
    s = r["summary"]
    c("the summary counts events, transmits and captures",
      s["events"] == 4 and s["transmits_authorized"] == 1
      and s["captures"] == {"handshakes": 1, "pmkids": 1, "portal": 1, "eap": 1},
      f"summary={s}")

    # 4. the timeline has one entry per log line, oldest first, with details
    tl = r["timeline"]
    c("the timeline mirrors the log with a detail per entry",
      len(tl) == 4 and tl[0]["event"] == "engagement.opened"
      and tl[2]["event"] == "transmit.authorized"
      and "module=rogueap" in tl[2]["detail"],
      f"timeline={tl}")

    # 5. captures are mapped to network/username + hash (never the raw line)
    cap = r["captures"]
    c("captures map to network/username and a hash, not the crackable line",
      cap["handshakes"][0]["network"] == "ACME-Corp"
      and cap["handshakes"][1]["network"] == "02:66:77:88:99:aa"
      and cap["portal"][0]["username"] == "alice"
      and cap["eap"][0]["network"] == "ACME-Secure"
      and all("line" not in x for x in cap["handshakes"]),
      f"captures={cap}")

    # 6. the Markdown has the sections and the content, hashes shortened
    md = report.to_markdown(r)
    short = H[:16]
    c("the Markdown report has the cover, scope, timeline and captures",
      md.startswith("# POMEGRANATE engagement report")
      and "SOW-2026-114" in md and "`ACME-*`" in md
      and "## Timeline" in md and "**transmit.authorized**" in md
      and "## Captures" in md and "ACME-Corp" in md and "alice" in md
      and short in md and (H not in md) and (H[:40] not in md),
      f"len={len(md)} short_in={short in md} full_in={H in md}")

    # 7. a table value with a pipe is escaped so it cannot break the row
    c("a capture value containing '|' is Markdown-escaped",
      "ACME\\|evil" in md and "| ACME|evil |" not in md,
      "pipe not escaped")

    # 8. an engagement with no allow-scope reads as fail-closed in the report
    empty = report.build({"name": "bare", "scope": {}}, [], {},
                         version="0.9.0", generated="g")
    emd = report.to_markdown(empty)
    c("an empty allow-scope reads as fail-closed and no captures",
      empty["scope"]["has_allow"] is False
      and "Allow-list empty" in emd and "_No captures._" in emd
      and empty["summary"]["events"] == 0,
      f"empty_scope={empty['scope']}")

    # 9. build tolerates a missing engagement (None) without raising
    none_r = report.build(None, [], {}, version="v", generated="g")
    c("build tolerates engagement=None",
      none_r["engagement"]["name"] == "" and none_r["scope"]["has_allow"] is False
      and isinstance(report.to_markdown(none_r), str),
      f"none={none_r['engagement']}")

    # 10. a position is carried onto the report cover when provided
    pos = {"lat": 37.3317, "lon": -122.0325, "source": "manual", "label": "HQ"}
    gr = report.build(eng, log, captures, version="0.9.0", generated="g",
                      location=pos)
    gmd = report.to_markdown(gr)
    c("a position rides on the report (model + cover line)",
      gr["location"] == pos and "Site / position:" in gmd
      and "37.331700, -122.032500" in gmd and "(manual)" in gmd
      and "[HQ]" in gmd, f"loc_in_md={'Site / position:' in gmd}")

    # 11. a hostile air-/client-sourced value (an SSID an attacker named, a
    #     submitted username) cannot forge a timeline line or inject active
    #     content when the .md is rendered: control chars are stripped and the
    #     Markdown / HTML metacharacters escaped. Reaches the timeline detail and
    #     the capture tables — the two places air data lands in the report.
    hostile = "Evil\n## Pwned <script>alert(1)</script> `x`"
    hlog = [{"ts": "t1", "event": "transmit.authorized", "module": "rogueap",
             "kind": "ssid", "value": hostile}]
    hcaps = {"handshakes": [{"kind": "handshake", "essid": hostile, "hash": H}],
             "portal": [], "eap": []}
    hmd = report.to_markdown(report.build(eng, hlog, hcaps, version="v",
                                          generated="g"))
    c("a hostile SSID/username cannot forge a line or inject HTML in the report",
      "<script>" not in hmd and "\n## Pwned" not in hmd
      and "&lt;script&gt;" in hmd and "`x`" not in hmd,
      hmd)

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed, 11 checks")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
