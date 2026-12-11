# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Engagement scope: the allow/deny lists and the fail-closed decision.

A subject is in scope when it matches the allow-list and matches nothing in the
deny-list. **Deny always wins**, and **the allow-list fails closed** — an empty
allow-list means nothing is in scope, so a fresh engagement can touch nothing
until the operator says what it may. This is the core's central correctness
property (docs/ARCHITECTURE.md, docs/ENGAGEMENT.md); a transmitting module asks
this one decision and never widens it.

Scope is kept per subject kind:

- ``ssid``    — an exact name or an fnmatch pattern (``Corp-*``);
- ``bssid``   — a full MAC (``02:aa:bb:cc:dd:ee``) or an OUI prefix (``02:aa:bb``);
- ``client``  — a client MAC or OUI prefix, as ``bssid``;
- ``net``     — a CIDR (``10.0.0.0/8``) or a VLAN (``vlan:100``);
- ``channel`` — a channel number (``36``) or a band (``band:2.4`` / ``band:5`` /
  ``band:6``). A band rule matches a subject written ``<band>:<channel>``
  (``5:36``); a bare channel number matches only an exact channel rule.
"""
import fnmatch
import ipaddress
import re

KINDS = ("ssid", "bssid", "client", "net", "channel")


def _octets(s):
    h = re.sub(r"[^0-9a-f]", "", s.lower())
    return [h[i:i + 2] for i in range(0, len(h), 2)]


_MAC_SEP = re.compile(r"[\s:.\-]")


def is_mac_entry(s):
    """is @s a MAC or OUI prefix — 1–6 hex octets, with ``:`` ``.`` ``-`` or
    whitespace as the separator? Used to reject a malformed ``bssid``/``client``
    entry at add() time. Without this a stray non-hex character is silently
    dropped by ``_octets`` and the entry *widens*: a typo'd ``02:gg:bb:cc:dd:ee``
    becomes the 5-octet prefix ``02:bb:cc:dd:ee`` and matches 256 MACs instead
    of one — a fail-dangerous silent broadening of scope, so it fails loud."""
    h = _MAC_SEP.sub("", str(s))
    return bool(h) and len(h) % 2 == 0 and len(h) <= 12 \
        and all(c in "0123456789abcdefABCDEF" for c in h)


def _match_mac(value, entry):
    """a full MAC matches itself; a shorter entry is an OUI/prefix match"""
    e, v = _octets(entry), _octets(value)
    return 1 <= len(e) <= 6 and len(v) == 6 and v[:len(e)] == e


def _match_ssid(value, entry):
    return fnmatch.fnmatchcase(value, entry)


def _match_net(value, entry):
    if entry.lower().startswith("vlan:"):
        return value.strip().lower() == entry.strip().lower()
    try:
        return ipaddress.ip_address(value.split("/")[0]) in \
            ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return value == entry


def _match_channel(value, entry):
    v, e = str(value).strip().lower(), str(entry).strip().lower()
    if e.startswith("band:"):
        band = e[5:]
        return (v.split(":")[0] == band) if ":" in v else (v == band)
    return v.split(":")[-1] == e


_MATCH = {"ssid": _match_ssid, "bssid": _match_mac, "client": _match_mac,
          "net": _match_net, "channel": _match_channel}


def match(kind, value, entry):
    """does subject @value of @kind match scope entry @entry?"""
    fn = _MATCH.get(kind)
    return bool(fn and fn(str(value), str(entry)))


class Scope:
    """an allow-list and a deny-list, each a map of kind -> entries"""

    def __init__(self, allow=None, deny=None):
        self.allow = {k: list((allow or {}).get(k, [])) for k in KINDS}
        self.deny = {k: list((deny or {}).get(k, [])) for k in KINDS}

    @classmethod
    def from_dict(cls, d):
        d = d or {}
        return cls(d.get("allow"), d.get("deny"))

    def to_dict(self):
        return {"allow": self.allow, "deny": self.deny}

    def _list(self, listname, kind):
        if listname not in ("allow", "deny"):
            raise ValueError(f"list must be allow or deny, not {listname!r}")
        if kind not in KINDS:
            raise ValueError(f"unknown kind {kind!r} "
                             f"(one of {', '.join(KINDS)})")
        return (self.allow if listname == "allow" else self.deny)[kind]

    def add(self, listname, kind, value):
        if not value:
            raise ValueError("a scope entry cannot be empty")
        lst = self._list(listname, kind)
        if kind in ("bssid", "client") and not is_mac_entry(value):
            raise ValueError(
                f"{kind} entry {value!r} is not a MAC or OUI prefix — expected "
                f"1-6 hex octets, e.g. 02:aa:bb or 02:aa:bb:cc:dd:ee")
        if value not in lst:
            lst.append(value)

    def remove(self, listname, kind, value):
        lst = self._list(listname, kind)
        if value in lst:
            lst.remove(value)

    def has_allow(self):
        """is anything allowed at all? (an empty allow-list is in scope of
        nothing)"""
        return any(self.allow[k] for k in KINDS)

    def decide(self, kind, value):
        """(in_scope, reason) for subject @value of @kind — deny wins, allow
        fails closed"""
        if kind not in KINDS:
            return False, f"unknown kind {kind!r}"
        hit = next((e for e in self.deny[kind] if match(kind, value, e)), None)
        if hit is not None:
            return False, f"denied by {kind} rule {hit!r}"
        hit = next((e for e in self.allow[kind] if match(kind, value, e)), None)
        if hit is not None:
            return True, f"allowed by {kind} rule {hit!r}"
        return False, f"no {kind} allow rule matches (fail-closed)"
