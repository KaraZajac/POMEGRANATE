# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Radio primitives for the audit radio: monitor mode and channel tuning.

The recon module needs a Wi-Fi radio in monitor mode and the ability to move it
across channels. That is the native path — nl80211 through ``iw`` — so this
drives ``iw`` (and ``ip``), rather than reimplementing it. It is the one place
that creates and tears down a monitor interface, so recon (and later the AP-mode
modules) do not each reinvent the dance.
"""
import os
import shutil
import subprocess

MON = "pom0"                    # the monitor interface recon owns
_TOOLS = {}


def _tool(name):
    """find @name, searching the sbin dirs sudo may drop from PATH"""
    if name not in _TOOLS:
        _TOOLS[name] = shutil.which(name) or next(
            (p for p in (f"/usr/sbin/{name}", f"/sbin/{name}",
                         f"/usr/bin/{name}") if os.path.exists(p)), "")
    return _TOOLS[name] or None


def available():
    return _tool("iw") is not None and _tool("ip") is not None


def _run(tool, *args, timeout=10, check=False):
    exe = _tool(tool)
    if not exe:
        return None
    try:
        r = subprocess.run([exe, *args], capture_output=True, text=True,
                           timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    return r


def phy_of(iface):
    """the wiphy name (e.g. ``phy0``) backing @iface, or None"""
    try:
        with open(f"/sys/class/net/{iface}/phy80211/name") as f:
            return f.read().strip()
    except OSError:
        pass
    r = _run("iw", "dev", iface, "info")
    if r and r.returncode == 0:
        for line in r.stdout.splitlines():
            line = line.strip()
            if line.startswith("wiphy "):
                return "phy" + line.split()[1]
    return None


def monitor_up(iface, mon=MON):
    """put @iface's radio into monitor mode as a fresh @mon interface, and
    return @mon. Raises OSError if the monitor cannot be created.

    NetworkManager and rfkill are quietened best-effort (they are there on the
    device's Debian, absent elsewhere); the managed interface is taken down and
    a monitor virtual interface put up in its place."""
    phy = phy_of(iface)
    if not phy:
        raise OSError(f"no wiphy for {iface}")
    _run("rfkill", "unblock", "wifi")                   # best-effort
    _run("nmcli", "dev", "set", iface, "managed", "no")  # best-effort
    monitor_down(mon)                                    # clear any stale one
    _run("ip", "link", "set", iface, "down")
    r = _run("iw", "phy", phy, "interface", "add", mon, "type", "monitor",
             "flags", "control", "otherbss")
    if r is None or r.returncode != 0:
        raise OSError(f"iw add monitor failed: "
                      f"{(r.stderr.strip() if r else 'iw not found')}")
    up = _run("ip", "link", "set", mon, "up")
    if up is None or up.returncode != 0:
        monitor_down(mon)
        raise OSError(f"ip link set {mon} up failed: "
                      f"{(up.stderr.strip() if up else 'ip not found')}")
    return mon


def monitor_down(mon=MON):
    """remove the monitor interface, if present (tolerant of its absence)"""
    _run("ip", "link", "set", mon, "down")
    _run("iw", "dev", mon, "del")


def set_channel(mon, channel):
    """tune @mon to @channel; return True on success"""
    r = _run("iw", "dev", mon, "set", "channel", str(channel))
    return bool(r and r.returncode == 0)


def link_up(iface):
    """bring @iface back up (after monitor teardown)"""
    _run("ip", "link", "set", iface, "up")
