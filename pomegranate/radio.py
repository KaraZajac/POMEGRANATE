# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Radio primitives for the audit radio: monitor mode and channel tuning.

The recon module needs a Wi-Fi radio in monitor mode and the ability to move it
across channels. That is the native path — nl80211 through ``iw`` — so this
drives ``iw`` (and ``ip``), rather than reimplementing it. It is the one place
that creates and tears down a monitor interface, so recon (and later the AP-mode
modules) do not each reinvent the dance.
"""
import hashlib
import os
import shutil
import subprocess
import time

MON = "pom0"                    # the monitor interface recon owns
AP_CONF = "/run/pomegranate/rogueap.conf"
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


def ip_path():
    """the ``ip`` binary, or None — enough on its own for address work (the
    portal assigns an address but drives no ``iw``)"""
    return _tool("ip")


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
    _hear_other_unicast(phy)            # so the monitor hears other stations
    return mon


# The MT7921 drops unicast between other stations (the DROP_OTHER_UC bit of the
# RX filter) by default, so a plain monitor hears only broadcast/multicast —
# beacons and probes, but not a 4-way handshake between two other devices.
# Clearing it (via mt76's register debugfs, as FlipCTL's monitor claim does) is
# what makes capture, and recon's station table, see unicast. Best-effort and
# MT7921-specific; harmless where the debugfs is absent.
_RXFILTER_REG = 0x820e5000
_DROP_OTHER_UC = 0x40000


def _hear_other_unicast(phy):
    base = f"/sys/kernel/debug/ieee80211/{phy}/mt76"
    try:
        with open(f"{base}/regidx", "w") as f:
            f.write(str(_RXFILTER_REG))
        with open(f"{base}/regval") as f:
            val = int(f.read().strip(), 0)
        with open(f"{base}/regval", "w") as f:
            f.write(str(val & ~_DROP_OTHER_UC))
        return True
    except (OSError, ValueError):
        return False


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


def address_add(iface, cidr):
    """add @cidr to @iface and bring it up; True on success. An address already
    present counts as success — the rogue AP's DHCP and portal deliberately
    share one gateway address, so whichever starts second finds it there. On any
    add failure (a duplicate reported oddly, a transient, a peer that just added
    it) we verify the address is actually on the interface and treat that as
    success, so the two never race each other out of starting."""
    _run("ip", "link", "set", iface, "up")
    r = _run("ip", "addr", "add", cidr, "dev", iface)
    if r is not None and (r.returncode == 0 or "File exists" in (r.stderr or "")):
        return True
    show = _run("ip", "-o", "addr", "show", "dev", iface)        # is it there?
    return bool(show and show.returncode == 0
                and cidr.split("/")[0] in (show.stdout or ""))


def address_del(iface, cidr):
    """remove @cidr from @iface, if present (tolerant of its absence)"""
    _run("ip", "addr", "del", cidr, "dev", iface)


# --- access-point mode (the rogue AP) ------------------------------------

def channel_to_freq(channel):
    """the centre frequency in MHz for a channel, 2.4 or 5 GHz, or None"""
    ch = int(channel)
    if ch == 14:
        return 2484
    if 1 <= ch <= 13:
        return 2407 + 5 * ch
    if 36 <= ch <= 177:
        return 5000 + 5 * ch
    return None


def ap_config(ssid, freq, security="open", psk=None):
    """the wpa_supplicant AP-mode config for @ssid on @freq. Pure.

    The SSID and the PSK are written as **hex**, never quoted. wpa_supplicant
    accepts ``ssid=<hex>`` and ``psk=<hex>`` and this carries any bytes verbatim
    — a real SSID may contain a quote, a space or non-ASCII (``Joe's "Cafe"``),
    which the old ``ssid="..."`` form would break out of or inject a directive
    through. For WPA2 the 256-bit PMK is derived here (PBKDF2-HMAC-SHA1, the
    802.11i KDF) and written as hex, so the passphrase never has to be quoted
    either. Raises OSError on a bad security or psk."""
    ssid_b = ssid.encode() if isinstance(ssid, str) else bytes(ssid)
    net = [f"ssid={ssid_b.hex()}", "mode=2", f"frequency={int(freq)}"]
    if security == "open":
        net.append("key_mgmt=NONE")
    elif security == "wpa2":
        if not psk:
            raise OSError("wpa2 needs a psk")
        psk_b = psk.encode() if isinstance(psk, str) else bytes(psk)
        if not 8 <= len(psk_b) <= 63:
            raise OSError("wpa2 psk must be 8-63 characters")
        pmk = hashlib.pbkdf2_hmac("sha1", psk_b, ssid_b, 4096, 32)
        net += ["key_mgmt=WPA-PSK", "proto=RSN", "pairwise=CCMP",
                f"psk={pmk.hex()}"]
    else:
        raise OSError(f"unsupported security {security!r}")
    return ("ctrl_interface=/run/wpa_supplicant\nnetwork={\n " +
            "\n ".join(net) + "\n}\n")


def ap_up(iface, ssid, channel, security="open", psk=None):
    """raise an access point on @iface with wpa_supplicant's AP mode (hostapd is
    not in the image; this is the native driver path). Returns @iface, or raises
    OSError if the interface does not enter AP mode."""
    freq = channel_to_freq(channel)
    if not freq:
        raise OSError(f"unsupported channel {channel}")
    conf = ap_config(ssid, freq, security, psk)

    _run("rfkill", "unblock", "wifi")                   # best-effort
    _run("nmcli", "dev", "set", iface, "managed", "no")  # best-effort
    _run("wpa_cli", "-i", iface, "terminate")            # clear any stale one
    try:
        os.makedirs("/run/pomegranate", exist_ok=True)
        with open(AP_CONF, "w") as f:
            f.write(conf)
    except OSError as e:
        raise OSError(f"cannot write the AP config: {e}")
    _run("ip", "link", "set", iface, "down")
    r = _run("wpa_supplicant", "-B", "-i", iface, "-c", AP_CONF,
             "-f", "/tmp/pom-wpa.log", timeout=30)
    if r is None or r.returncode != 0:
        raise OSError("wpa_supplicant failed: "
                      + (r.stderr.strip() if r else "not found"))
    for _ in range(4):                                   # it comes up async
        time.sleep(1)
        info = _run("iw", "dev", iface, "info")
        if info and "type AP" in info.stdout:
            return iface
    ap_down(iface)
    raise OSError("interface did not enter AP mode")


def ap_down(iface):
    """stop the access point and hand the interface back (via the control
    socket, never a broad process kill)"""
    _run("wpa_cli", "-i", iface, "terminate")
    _run("ip", "link", "set", iface, "up")


def ap_stations(iface):
    """the MACs of the stations associated to the AP on @iface"""
    r = _run("iw", "dev", iface, "station", "dump")
    if not r or r.returncode != 0:
        return []
    return [line.split()[1] for line in r.stdout.splitlines()
            if line.strip().startswith("Station ")]


def bt_available():
    """is a Bluetooth adapter present? (an HCI device under /sys/class/bluetooth).
    The emulator image carries none, so a BLE scan gates honestly on this."""
    try:
        return bool(os.listdir("/sys/class/bluetooth"))
    except OSError:
        return False
