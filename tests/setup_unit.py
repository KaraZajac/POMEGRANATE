#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for first-run setup and the authorization
affirmation (no emulator).

    tests/setup_unit.py

M8 increment 2 adds the operator's affirmation of authorization — recorded, not
a gate (docs/ENGAGEMENT.md): logged as evidence and shown on the report cover,
while the transmit gate stays the authorization reference + a non-empty
allow-scope. These checks drive the real core handlers on a loopback Daemon (a
temp state dir, no socket serving): the terms op is open, affirm/setup are
gated, `engagement.setup` opens a scoped engagement and logs the affirmation in
order, the engagement read-back and the report carry it, and the edge cases
(no accept, no name, a bad scope kind) fail cleanly. Standard library only.
"""
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import authorization as authz        # noqa: E402
from pomegranate import daemon as dmod                 # noqa: E402
from pomegranate import engagement as eng              # noqa: E402


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


def events(d, kind=None):
    log = d.handle({"op": "engagement.log"}, authenticated=True).get("log", [])
    return [e for e in log if kind is None or e.get("event") == kind]


def main():
    c = Checks()

    # --- the terms module (pure) ---------------------------------------
    import hashlib
    c("the authorization terms and version are defined",
      bool(authz.TERMS.strip()) and authz.TERMS_VERSION
      and authz.terms_hash() == hashlib.sha256(authz.TERMS.encode()).hexdigest())
    a = authz.affirmation("kara")
    c("affirmation() records operator, terms version+hash, and a time",
      a["operator"] == "kara" and a["terms_version"] == authz.TERMS_VERSION
      and a["terms_hash"] == authz.terms_hash() and isinstance(a["at"], str)
      and a["at"], f"aff={a}")

    # --- engagement.affirm records on the engagement (pure Store) -------
    with tempfile.TemporaryDirectory() as tmp:
        store = eng.Store(tmp)
        e = store.open("bare", operator="op", authorization="SOW-0")
        rec = e.affirm(authz.affirmation("op"))
        e2 = eng.Store(tmp).active()
        c("affirm persists on the engagement and appends to the log",
          e2.affirmation and e2.affirmation["operator"] == "op"
          and e2.to_dict()["affirmation"]["terms_version"] == authz.TERMS_VERSION
          and any(x.get("event") == "engagement.affirmed"
                  for x in [__import__("json").loads(l) for l in
                            open(e2.log_path)]),
          f"rec={rec}")

    # --- the core handlers on a loopback daemon ------------------------
    with tempfile.TemporaryDirectory() as tmp:
        d = dmod.Daemon(sock=str(pathlib.Path(tmp) / "api.sock"), state_dir=tmp)

        # terms is an OPEN op (viewing is not acting)
        t_un = d.handle({"op": "engagement.terms"}, authenticated=False)
        c("engagement.terms is open and returns the terms + version",
          t_un.get("ok") and authz.TERMS[:20] in t_un.get("terms", "")
          and t_un.get("terms_version") == authz.TERMS_VERSION,
          f"terms={t_un}")

        # setup and affirm are gated
        g1 = d.handle({"op": "engagement.setup", "name": "x", "accept": True},
                      authenticated=False)
        g2 = d.handle({"op": "engagement.affirm", "accept": True},
                      authenticated=False)
        c("engagement.setup and engagement.affirm are gated (unauth refused)",
          g1.get("auth") is True and not g1.get("ok")
          and g2.get("auth") is True and not g2.get("ok"),
          f"setup={g1} affirm={g2}")

        # setup WITHOUT accept returns the terms and opens nothing
        na = d.handle({"op": "engagement.setup", "name": "NoAccept",
                       "authorization": "SOW-1"}, authenticated=True)
        c("setup without accept returns the terms and opens no engagement",
          not na.get("ok") and na.get("accept_required") is True
          and na.get("terms")
          and d.handle({"op": "engagement"}, authenticated=True)
                .get("engagement") is None,
          f"na_ok={na.get('ok')} active={d.handle({'op':'engagement'},authenticated=True).get('engagement')}")

        # setup WITH accept: opens a scoped engagement and affirms
        su = d.handle({"op": "engagement.setup", "name": "Acme HQ",
                       "operator": "kara", "client": "ACME",
                       "authorization": "SOW-114", "accept": True,
                       "allow": [{"kind": "ssid", "value": "Acme-*"}],
                       "deny": [{"kind": "ssid", "value": "Acme-Guest"}]},
                      authenticated=True)
        e = su.get("engagement", {})
        c("setup opens the engagement with its identity and authorization",
          su.get("ok") and e.get("name") == "Acme HQ"
          and e.get("operator") == "kara" and e.get("client") == "ACME"
          and e.get("authorization") == "SOW-114", f"setup={su}")
        c("setup records the affirmation on the engagement",
          (e.get("affirmation") or {}).get("operator") == "kara"
          and e["affirmation"]["terms_version"] == authz.TERMS_VERSION
          and (su.get("affirmation") or {}).get("terms_hash") == authz.terms_hash(),
          f"aff={e.get('affirmation')}")
        c("setup seeds the allow and deny scope",
          e.get("scope", {}).get("allow", {}).get("ssid") == ["Acme-*"]
          and e["scope"].get("deny", {}).get("ssid") == ["Acme-Guest"],
          f"scope={e.get('scope')}")
        c("the freshly set-up engagement may transmit (authz + allow-scope)",
          su.get("can_transmit") is True, f"reason={su.get('reason')}")

        # the log carries opened -> scope.add -> affirmed, in order
        evs = [x.get("event") for x in events(d)]
        c("the log records opening, each scope add, and the affirmation in order",
          "engagement.opened" in evs and evs.count("scope.add") == 2
          and "engagement.affirmed" in evs
          and evs.index("engagement.opened") < evs.index("scope.add")
          < evs.index("engagement.affirmed"), f"events={evs}")

        # the plain read carries the affirmation
        rd = d.handle({"op": "engagement"}, authenticated=False)
        c("the engagement read-back carries the affirmation",
          (rd.get("engagement", {}).get("affirmation") or {}).get("operator")
          == "kara", f"read={rd.get('engagement', {}).get('affirmation')}")

        # affirm again (a re-affirmation) is logged, and needs accept
        aff_na = d.handle({"op": "engagement.affirm"}, authenticated=True)
        aff_ok = d.handle({"op": "engagement.affirm", "operator": "kara2",
                           "accept": True}, authenticated=True)
        c("affirm needs accept, and a fresh affirm is recorded and logged",
          aff_na.get("accept_required") is True and aff_ok.get("ok")
          and aff_ok["affirmation"]["operator"] == "kara2"
          and len(events(d, "engagement.affirmed")) == 2,
          f"na={aff_na.get('accept_required')} ok={aff_ok.get('ok')}")

        # the report carries the affirmation on its cover
        rep = d.handle({"op": "engagement.report"}, authenticated=False)
        md = rep.get("markdown", "")
        c("the report cover shows the authorization affirmation",
          rep.get("ok") and "Authorization affirmed" in md
          and "kara2" in md and f"terms v{authz.TERMS_VERSION}" in md,
          f"ok={rep.get('ok')} has_line={'Authorization affirmed' in md}")

    # --- edge cases: a clean failure, no crash -------------------------
    with tempfile.TemporaryDirectory() as tmp:
        d = dmod.Daemon(sock=str(pathlib.Path(tmp) / "api.sock"), state_dir=tmp)
        no_name = d.handle({"op": "engagement.setup", "accept": True},
                           authenticated=True)
        bad_kind = d.handle({"op": "engagement.setup", "name": "Bad",
                             "authorization": "SOW-2", "accept": True,
                             "allow": [{"kind": "bogus", "value": "x"}]},
                            authenticated=True)
        c("setup fails cleanly on a missing name and a bad scope kind",
          not no_name.get("ok") and "name" in no_name.get("error", "").lower()
          and not bad_kind.get("ok") and "scope" in bad_kind.get("error", ""),
          f"no_name={no_name} bad_kind={bad_kind}")

    n = 13
    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed, {n} checks")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
