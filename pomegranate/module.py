# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The module framework: the fixed shape every feature behind the core has.

Each feature — recon, rogue AP, portal, capture, deauth, the detectors — is a
`Module` with one lifecycle (`describe` / `configure` / `start` / `stop` /
`status`). Its `describe` declares what it is and what it needs, so the core can
refuse to run it wrongly (see docs/ARCHITECTURE.md):

- ``side``: ``red``, ``blue`` or ``both``.
- ``interfaces``: the roles it needs, e.g. an ``audit`` radio.
- ``transmits``: whether it puts energy on the air (a rogue AP or a deauth does;
  a monitor survey does not).

A module registers with ``@register`` so the core can discover it. recon is the
first; it sets the pattern the rest follow.
"""
import sys


class ModuleError(Exception):
    """a module could not do what was asked (e.g. no audit radio); the core
    turns it into an error reply rather than a crash."""


class Module:
    NAME = ""
    SIDE = "both"               # red | blue | both
    INTERFACES = ()             # the roles it needs, e.g. ("audit",)
    TRANSMITS = False           # does it put energy on the air?

    def __init__(self, core):
        self.core = core        # the Daemon: state_dir, and events later

    # --- the lifecycle -------------------------------------------------

    def configure(self, **kw):
        """accept settings (only when not running); raise ModuleError if not"""

    def start(self):
        """begin work; raise ModuleError if it cannot (e.g. no audit radio)"""
        raise ModuleError(f"{self.NAME}: start not implemented")

    def stop(self):
        """end work and return every radio it owns to a safe state"""

    def running(self):
        return False

    def status(self):
        """a small dict of what it is doing now"""
        return {}

    def describe(self):
        """what it is, what it needs, and whether it is running"""
        return {"name": self.NAME, "side": self.SIDE,
                "interfaces": list(self.INTERFACES), "transmits": self.TRANSMITS,
                "running": self.running(), "status": self.status()}


REGISTRY = {}


def register(cls):
    """register a Module subclass under its NAME; use as a class decorator"""
    REGISTRY[cls.NAME] = cls
    return cls


def build(core):
    """instantiate every registered module, bound to @core; a module that cannot
    be instantiated is skipped (so one bad plugin cannot stop the core)"""
    out = {}
    for name, cls in REGISTRY.items():
        try:
            out[name] = cls(core)
        except Exception as ex:                     # noqa: BLE001 (isolate plugins)
            sys.stderr.write(f"pomegranate: module {name!r} failed to "
                             f"instantiate: {ex}\n")
    return out


def audit_wifi(state_dir):
    """the name of the Wi-Fi interface holding the ``audit`` role, or None —
    the radio the audit modules (recon, rogue AP, …) work on"""
    from . import interfaces                  # local: avoid an import cycle
    from . import roles as roles_mod
    roles = roles_mod.Roles(state_dir)
    for rec in interfaces.discover():
        if rec["kind"] == interfaces.WIFI and \
                roles.of(rec["name"]) == roles_mod.AUDIT:
            return rec["name"]
    return None
