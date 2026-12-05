# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The authorization terms the operator affirms at first run.

Affirming is *recorded, not a gate*: the affirmation is written to the
engagement log as evidence (docs/ENGAGEMENT.md — "the operator's affirmation of
authorization"), and surfaced on the report cover. It does not replace or widen
the transmit gate, which stays the engagement's authorization reference plus a
non-empty allow-scope, decided at the core (``engagement.can_transmit``). The
point is a clear, timestamped human acceptance in the record — the way a
professional assessment already runs — not a second lock to pick.
"""
import datetime
import hashlib

TERMS_VERSION = "1"

TERMS = """\
POMEGRANATE drives radios and can transmit (rogue AP, deauth, evil twin). By
affirming, the operator states, for this engagement:

  * They are authorized to test the networks, devices and premises in the
    engagement's scope; the authorization reference on the engagement records
    where that authorization is written down (the ticket, SOW, or permission).
  * They will act only within the engagement's scope and within the law.
  * The engagement log is the evidence trail of what was done, and this
    affirmation is part of it.

This affirmation widens nothing: transmitting modules still run only against the
engagement's allow-scope, and refuse once the end time has passed.
"""


def terms_hash(text=TERMS):
    """a stable fingerprint of the terms text, stamped into the affirmation so
    the record shows exactly what was accepted."""
    return hashlib.sha256(text.encode()).hexdigest()


def affirmation(operator, now=None):
    """the record written to the engagement and its log when the operator
    affirms: who, which terms (version + hash), and when."""
    at = (now or datetime.datetime.now(datetime.timezone.utc)).isoformat()
    return {"operator": operator or "", "terms_version": TERMS_VERSION,
            "terms_hash": terms_hash(), "at": at}
