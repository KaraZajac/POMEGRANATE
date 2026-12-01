# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The interface role model and its persistence.

Every interface is assigned one role, and the core brings it up to suit. Roles
are persisted so they survive a restart of the service. See the role table in
docs/ARCHITECTURE.md.

This increment holds the role record and a minimal link bring-up (up for an
assigned working role, down for ``off``). The richer per-role setup — a default
route and NAT for an uplink, the management firewall zone, monitor/AP mode for
an audit radio, target isolation — comes with later M2 increments, on this same
record.
"""
import json
import os
import subprocess
import tempfile

UPLINK = "uplink"           # carries internet; default route + NAT source
MANAGEMENT = "management"   # hosts the API and SSH; its own firewall zone
AUDIT = "audit"             # a radio doing the work (monitor, or AP)
TARGET = "target"           # a network under test; isolated from management
OFF = "off"                 # held down
UNSET = "unset"             # no role assigned yet (the reported default)

# the roles an operator may assign
ROLES = (UPLINK, MANAGEMENT, AUDIT, TARGET, OFF)
# roles whose link should be up
_UP_ROLES = (UPLINK, MANAGEMENT, AUDIT, TARGET)

DEFAULT_STATE_DIR = "/var/lib/pomegranate"


class Roles:
    """the persisted map of interface name -> role"""

    def __init__(self, state_dir=DEFAULT_STATE_DIR):
        self.state_dir = state_dir
        self.path = os.path.join(state_dir, "roles.json")
        self._assign = self._load()

    def _load(self):
        try:
            with open(self.path) as f:
                data = json.load(f)
            if isinstance(data, dict):
                return {str(k): str(v) for k, v in data.items()}
        except (OSError, ValueError):
            pass
        return {}

    def _save(self):
        os.makedirs(self.state_dir, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.state_dir)
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(self._assign, f, indent=2, sort_keys=True)
                f.write("\n")
            os.replace(tmp, self.path)          # atomic
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def of(self, name):
        """the role assigned to @name, or UNSET"""
        return self._assign.get(name, UNSET)

    def all(self):
        return dict(self._assign)

    def set(self, name, role):
        """assign @role to @name (UNSET clears it); persist. Raises
        ValueError on an unknown role or a non-assignable interface."""
        if name == "lo":
            raise ValueError("the loopback interface takes no role")
        if role == UNSET:
            self._assign.pop(name, None)
        elif role in ROLES:
            self._assign[name] = role
        else:
            raise ValueError(f"unknown role: {role!r}")
        self._save()


def apply(name, role):
    """bring @name's link into line with @role: up for a working role, down
    for ``off``; UNSET and loopback are left untouched. Returns a small record
    of what was done, or None when nothing was."""
    if name == "lo" or role == UNSET:
        return None
    action = "down" if role == OFF else "up"
    try:
        r = subprocess.run(["ip", "link", "set", name, action],
                           capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as e:
        return {"action": action, "ok": False, "error": str(e)}
    return {"action": action, "ok": r.returncode == 0,
            "error": r.stderr.strip() or None}
