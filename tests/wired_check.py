#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks wired recon on a running Flipper One.

    tests/wired_check.py [--keep]

Boots FlipperOneEmu with its second Ethernet port (gmac1 / end1) wired to a
stream socket (`run --lan`, the device's `lan.sock`), then injects LLDP and CDP
announcements into that socket the way a switch would put them on the wire, and
checks that wired recon, listening on the target port, captures them: the LLDP
and CDP neighbours with their ports and native VLANs, and the VLANs discovered.

Needs a Flipper OS build in the emulator (scripts/fetch_os.py). Standard library
only; one guest, torn down afterwards unless you pass --keep.
"""
import argparse
import os
import pathlib
import shutil
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import emu                                           # noqa: E402


def macb(s):
    return bytes(int(x, 16) for x in s.split(":"))


def ltlv(t, v):
    return struct.pack("!H", (t << 9) | len(v)) + v


def lldp_frame():
    pdu = (ltlv(1, bytes([4]) + macb("00:11:22:33:44:55"))
           + ltlv(2, bytes([7]) + b"Gi0/2") + ltlv(3, struct.pack("!H", 120))
           + ltlv(5, b"core-sw") + ltlv(6, b"Cisco IOS")
           + ltlv(127, b"\x00\x80\xc2" + bytes([1]) + struct.pack("!H", 10))
           + ltlv(0, b""))
    return (macb("01:80:c2:00:00:0e") + macb("00:11:22:33:44:55")
            + struct.pack("!H", 0x88CC) + pdu)


def ctlv(t, v):
    return struct.pack("!HH", t, len(v) + 4) + v


def cdp_frame():
    pdu = (bytes([2, 180, 0, 0]) + ctlv(1, b"edge-sw") + ctlv(3, b"Fa0/3")
           + ctlv(6, b"cisco 2960") + ctlv(0x000A, struct.pack("!H", 99)))
    body = b"\xaa\xaa\x03\x00\x00\x0c\x20\x00" + pdu
    return (macb("01:00:0c:cc:cc:cc") + macb("aa:bb:cc:00:00:03")
            + struct.pack("!H", len(body)) + body)


def dhcp_offer_frame():
    cmac = macb("12:34:56:78:9a:bc")
    bootp = (struct.pack("!BBBB", 2, 1, 6, 0) + struct.pack("!I", 0x1234)
             + struct.pack("!HH", 0, 0)
             + socket.inet_aton("0.0.0.0") + socket.inet_aton("192.168.1.50")
             + socket.inet_aton("192.168.1.1") + socket.inet_aton("0.0.0.0")
             + cmac + b"\x00" * 10 + b"\x00" * 192 + b"\x63\x82\x53\x63"
             + bytes([53, 1, 2]) + bytes([54, 4]) + socket.inet_aton("192.168.1.1")
             + bytes([1, 4]) + socket.inet_aton("255.255.255.0")
             + bytes([3, 4]) + socket.inet_aton("192.168.1.1")
             + bytes([6, 4]) + socket.inet_aton("8.8.8.8")
             + bytes([15, 10]) + b"corp.local"
             + bytes([51, 4]) + struct.pack("!I", 86400) + bytes([255]))
    udp = struct.pack("!HHHH", 67, 68, 8 + len(bootp), 0) + bootp
    ip = (struct.pack("!BBH", 0x45, 0, 20 + len(udp)) + struct.pack("!HH", 0, 0)
          + struct.pack("!BBH", 64, 17, 0) + socket.inet_aton("192.168.1.1")
          + socket.inet_aton("255.255.255.255") + udp)
    return (macb("ff:ff:ff:ff:ff:ff") + macb("00:de:ad:be:ef:01")
            + struct.pack("!H", 0x0800) + ip)


def ipv4_frame(src_mac, src_ip):
    ip = (struct.pack("!BBH", 0x45, 0, 28) + struct.pack("!HH", 0, 0)
          + struct.pack("!BBH", 64, 6, 0) + socket.inet_aton(src_ip)
          + socket.inet_aton("192.168.1.1") + b"\x00" * 8)
    return (macb("aa:bb:cc:dd:ee:ff") + macb(src_mac)
            + struct.pack("!H", 0x0800) + ip)


class Injector(threading.Thread):
    """connect to the device's lan.sock and keep putting LLDP/CDP frames on the
    wire (QEMU stream framing: a 4-byte big-endian length before each frame)."""
    def __init__(self, sock_path):
        super().__init__(daemon=True)
        self.sock_path = str(sock_path)
        self._stop = threading.Event()
        self.error = None
        self.sent = 0

    def run(self):
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            for _ in range(50):
                try:
                    s.connect(self.sock_path)
                    break
                except OSError:
                    time.sleep(0.2)
            frames = [lldp_frame(), cdp_frame(), dhcp_offer_frame(),
                      ipv4_frame("12:34:56:78:9a:bc", "192.168.1.50")]
            while not self._stop.is_set():
                for f in frames:
                    s.sendall(struct.pack(">I", len(f)) + f)
                    self.sent += 1
                time.sleep(0.5)
            s.close()
        except OSError as e:
            self.error = str(e)

    def stop(self):
        self._stop.set()


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true", help="keep the device afterwards")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    name = f"pomwire-{os.getpid()}"
    d, con = emu.boot(name, flags=("--lan",))
    inj = Injector(d / "lan.sock")
    try:
        emu.ship(con)
        s0 = emu.start_daemon(con)
        check("the core starts and its API answers",
              bool(s0 and s0.get("ok")), f"status={s0} log={emu.daemon_log(con)}")

        # find the wired port backed by the lan stream, give it the target role
        ifr = emu.pomctl(con, "interfaces")
        eths = [i["name"] for i in ifr.get("interfaces", [])
                if i["kind"] == "ethernet"]
        iface = "end1" if "end1" in eths else (eths[0] if eths else None)
        check("the device has a wired (Ethernet) port for the target role",
              bool(iface), f"ethernets={eths}")
        emu.pomctl(con, f"set-role {iface} target")

        inj.start()                                  # forms the link + injects
        time.sleep(1)
        start = emu.pomctl(con, "module start wired-recon")
        check("wired-recon starts on the target port",
              start.get("ok") and emu.pomctl(con, "wired").get("status", {})
              .get("listening") is True, f"start={start}")

        # let the survey hear a few rounds of announcements
        picture = {}
        for _ in range(15):
            time.sleep(1)
            picture = emu.pomctl(con, "wired")
            nbs = {n["device"]: n for n in picture.get("neighbours", [])}
            if "core-sw" in nbs and "edge-sw" in nbs and picture.get("network"):
                break
        inj.stop()
        nbs = {n["device"]: n for n in picture.get("neighbours", [])}
        vlans = {v["vid"] for v in picture.get("vlans", [])}
        net = picture.get("network") or {}
        hosts = {h["mac"]: h for h in picture.get("hosts", [])}

        check("the LLDP neighbour is captured over the wire (port + native VLAN)",
              "core-sw" in nbs and nbs["core-sw"]["proto"] == "lldp"
              and nbs["core-sw"]["port"] == "Gi0/2"
              and nbs["core-sw"]["native_vlan"] == 10,
              f"neighbours={list(nbs)} sent={inj.sent} err={inj.error}")
        check("the CDP neighbour is captured, and both VLANs discovered",
              "edge-sw" in nbs and nbs["edge-sw"]["proto"] == "cdp"
              and nbs["edge-sw"]["native_vlan"] == 99
              and {10, 99} <= vlans,
              f"neighbours={list(nbs)} vlans={sorted(vlans)}")
        check("a DHCP offer on the wire reveals the network",
              net.get("offered_ip") == "192.168.1.50"
              and net.get("subnet") == "255.255.255.0"
              and net.get("routers") == ["192.168.1.1"], f"network={net}")
        check("an IP host on the wire lands in the host inventory",
              hosts.get("12:34:56:78:9a:bc", {}).get("ips") == ["192.168.1.50"],
              f"hosts={list(hosts)}")

        dt = int(time.time() - t0)
        print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
              f"7 checks, {dt}s")
        return 1 if check.failed else 0
    finally:
        inj.stop()
        emu.stop(name)
        if not args.keep and d.is_dir() and d.name.startswith("pomwire-"):
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
