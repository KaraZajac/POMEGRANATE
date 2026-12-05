# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The engagement: a named, scoped, logged session.

Everything POMEGRANATE does happens inside an engagement — there is no "just
run it" mode for anything that transmits (docs/ENGAGEMENT.md). An engagement
has an identity (a name, the operator, the client, an authorization reference,
and a start and optional end time), a scope, and an append-only log. One
engagement is active at a time; it and its log live under
``<base>/engagements/<id>/``, and the active one is named in ``<base>/active.json``.

The core will not let a transmitting module run until an engagement exists with
an authorization reference and a non-empty allow-scope, and refuses once the end
time has passed — ``can_transmit()`` is that gate, failing closed.
"""
import datetime
import json
import os
import re
import secrets

from . import engagementlog as logmod
from .scope import Scope


def _slug(name):
    s = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return s or "engagement"


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def _write_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=2)
        f.write("\n")
    os.replace(tmp, path)


class Engagement:
    """one engagement: its identity, its scope, and its log"""

    def __init__(self, path, data):
        self.path = path
        self.id = data["id"]
        self.name = data.get("name", "")
        self.operator = data.get("operator", "")
        self.client = data.get("client", "")
        self.authorization = data.get("authorization", "")
        self.opened = data.get("opened")
        self.ends = data.get("ends")                # ISO-8601 string, or None
        self.scope = Scope.from_dict(data.get("scope"))
        # the operator's affirmation of authorization: evidence, not a gate
        # (docs/ENGAGEMENT.md). {operator, terms_version, terms_hash, at} or None.
        self.affirmation = data.get("affirmation")

    @property
    def json_path(self):
        return os.path.join(self.path, "engagement.json")

    @property
    def log_path(self):
        return os.path.join(self.path, "log.jsonl")

    @property
    def captures_dir(self):
        return os.path.join(self.path, "captures")

    def to_dict(self):
        return {"id": self.id, "name": self.name, "operator": self.operator,
                "client": self.client, "authorization": self.authorization,
                "opened": self.opened, "ends": self.ends,
                "scope": self.scope.to_dict(), "affirmation": self.affirmation}

    def save(self):
        os.makedirs(self.path, exist_ok=True)
        _write_json(self.json_path, self.to_dict())

    def affirm(self, record):
        """record the operator's affirmation of authorization — evidence, not a
        gate (docs/ENGAGEMENT.md). Persist it on the engagement and append it to
        the log. @record is an ``authorization.affirmation()`` dict."""
        self.affirmation = dict(record)
        self.save()
        self.log({"event": "engagement.affirmed", **record})
        return self.affirmation

    def log(self, event):
        logmod.append(self.log_path, event)

    def in_scope(self, kind, value):
        return self.scope.decide(kind, value)

    def expired(self, now=None):
        if not self.ends:
            return False
        try:
            return (now or _now()) > datetime.datetime.fromisoformat(self.ends)
        except ValueError:
            return False

    def can_transmit(self, now=None):
        """(ok, reason): may a transmitting module run right now? Fails
        closed — no authorization, an empty allow-scope, or a passed end
        time each means no."""
        if not self.authorization:
            return False, "no authorization reference on the engagement"
        if not self.scope.has_allow():
            return False, "the allow-scope is empty (nothing is in scope)"
        if self.expired(now):
            return False, "the engagement's end time has passed"
        return True, "ok"


class Store:
    """the engagements on disk, and which one is active"""

    def __init__(self, base_dir):
        self.base = base_dir
        self.engagements = os.path.join(base_dir, "engagements")
        self.active_file = os.path.join(base_dir, "active.json")

    def _active_id(self):
        try:
            with open(self.active_file) as f:
                return json.load(f).get("id")
        except (OSError, ValueError):
            return None

    def _set_active(self, eid):
        os.makedirs(self.base, exist_ok=True)
        _write_json(self.active_file, {"id": eid})

    def active(self):
        eid = self._active_id()
        if not eid:
            return None
        p = os.path.join(self.engagements, eid)
        try:
            with open(os.path.join(p, "engagement.json")) as f:
                return Engagement(p, json.load(f))
        except (OSError, ValueError):
            return None

    def open(self, name, operator="", client="", authorization="", ends=None):
        if not name:
            raise ValueError("an engagement needs a name")
        eid = f"{datetime.date.today().isoformat()}-{_slug(name)}-" \
              f"{secrets.token_hex(2)}"
        p = os.path.join(self.engagements, eid)
        if os.path.exists(p):
            raise ValueError("engagement id collision; try again")
        e = Engagement(p, {"id": eid, "name": name, "operator": operator,
                           "client": client, "authorization": authorization,
                           "opened": _now().isoformat(), "ends": ends,
                           "scope": {}})
        e.save()
        os.makedirs(e.captures_dir, exist_ok=True)
        e.log({"event": "engagement.opened", "name": name,
               "operator": operator, "client": client,
               "authorization": authorization, "ends": ends})
        self._set_active(eid)
        return e

    def close(self):
        e = self.active()
        if e:
            e.log({"event": "engagement.closed"})
        try:
            os.unlink(self.active_file)
        except OSError:
            pass
        return e
