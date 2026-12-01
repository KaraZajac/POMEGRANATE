# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Discovering the device's network interfaces and classifying them.

Discovery reads ``/sys/class/net`` directly, so it needs no external tools and
works the same on real hardware and in FlipperOneEmu. An interface is
classified by the signals the kernel exposes — a wireless directory, the
device ``DEVTYPE``, the bound driver — rather than by name alone, so the
classification holds when names differ. Addresses are read with ``ip`` when it
is present, best-effort.
"""
import os
import subprocess

SYS = "/sys/class/net"

# the interface kinds POMEGRANATE distinguishes
WIFI = "wifi"             # an 802.11 radio (the MT7921, or a USB adapter)
ETHERNET = "ethernet"     # a wired port (the RK3576's GbE MACs)
WWAN = "wwan"             # the 5G modem's data interface
USB = "usb"               # the USB gadget network (management over USB-C)
LOOPBACK = "loopback"
OTHER = "other"

# drivers that mean "this is the USB device-gadget network", not a wired port
_GADGET_DRIVERS = ("g_ether", "g_ncm", "usb_f_ncm", "usb_f_ecm", "cdc_ncm",
                   "cdc_ether", "cdc_subset")


def _read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ""


def _uevent(name):
    out = {}
    for line in _read(f"{SYS}/{name}/uevent").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


def _driver(name):
    try:
        return os.path.basename(os.readlink(f"{SYS}/{name}/device/driver"))
    except OSError:
        return ""


def _classify(name):
    if name == "lo":
        return LOOPBACK
    # a wireless PHY is the surest signal for Wi-Fi
    if os.path.isdir(f"{SYS}/{name}/wireless") or \
            os.path.exists(f"{SYS}/{name}/phy80211"):
        return WIFI
    devtype = _uevent(name).get("DEVTYPE", "")
    if devtype == "wwan" or name.startswith(("wwan", "wwp")):
        return WWAN
    driver = _driver(name)
    if driver in _GADGET_DRIVERS or devtype == "gadget" or \
            name.startswith("usb"):
        return USB
    # an ARPHRD_ETHER device (type 1) that is none of the above is a wired port
    if _read(f"{SYS}/{name}/type") == "1":
        return ETHERNET
    return OTHER


def _is_up(name):
    """administratively up (IFF_UP set), independent of carrier"""
    try:
        return bool(int(_read(f"{SYS}/{name}/flags") or "0", 16) & 0x1)
    except ValueError:
        return False


def _addrs(name):
    """the interface's IP addresses (CIDR), best-effort via ``ip``"""
    try:
        r = subprocess.run(["ip", "-o", "addr", "show", "dev", name],
                           capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return []
    addrs = []
    for line in r.stdout.splitlines():
        tok = line.split()
        for key in ("inet", "inet6"):
            if key in tok:
                addrs.append(tok[tok.index(key) + 1])
    return addrs


def one(name):
    """the record for a single interface by name"""
    return {
        "name": name,
        "kind": _classify(name),
        "mac": _read(f"{SYS}/{name}/address"),
        "up": _is_up(name),
        "operstate": _read(f"{SYS}/{name}/operstate") or "unknown",
        "driver": _driver(name),
        "addrs": _addrs(name),
    }


def discover():
    """every network interface the kernel knows, sorted by name"""
    names = sorted(os.listdir(SYS)) if os.path.isdir(SYS) else []
    return [one(name) for name in names]
