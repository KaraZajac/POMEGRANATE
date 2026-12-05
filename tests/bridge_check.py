#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks the inline bridge on a running Flipper One.

    tests/bridge_check.py [--keep]

Boots FlipperOneEmu with both Ethernet ports backed (`run --net --lan`, so end0
is the wall side and end1 the victim side, wired to a stream socket), then drives
the inline-bridge module: the core's transmit gate refuses an out-of-scope target
on the device; an in-scope start builds the transparent bridge (both ports
enslaved, no address, EAPOL forwarded); a frame injected on the victim side is
learnt as the victim's MAC; and stop tears it down.

Standing a real 802.1X switch to bypass is beyond the emulator (no NAC); this
proves the bridge, its EAPOL transparency, the scope gate, and the victim-MAC
learning. Needs a Flipper OS build (scripts/fetch_os.py). Standard library only.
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

VICTIM_MAC = "02:11:22:33:44:55"


def victim_frame():
    def mb(s):
        return bytes(int(x, 16) for x in s.split(":"))
    arp = (struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + mb(VICTIM_MAC)
           + socket.inet_aton("10.0.0.9") + mb("00:00:00:00:00:00")
           + socket.inet_aton("10.0.0.1"))
    return mb("ff:ff:ff:ff:ff:ff") + mb(VICTIM_MAC) + struct.pack("!H", 0x0806) + arp


class Injector(threading.Thread):
    """keep the victim side connected and putting frames on the wire: the
    stream link must stay up (carrier) for the bridge port to forward and learn
    — closing it drops the port to disabled and flushes what it learnt."""
    def __init__(self, sock_path, frame):
        super().__init__(daemon=True)
        self.sock_path = str(sock_path)
        self.frame = frame
        self._stop = threading.Event()
        self.error = None

    def run(self):
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            for _ in range(50):
                try:
                    s.connect(self.sock_path)
                    break
                except OSError:
                    time.sleep(0.2)
            while not self._stop.is_set():
                s.sendall(struct.pack(">I", len(self.frame)) + self.frame)
                time.sleep(0.3)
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
    name = f"pombridge-{os.getpid()}"
    d, con = emu.boot(name, flags=("--net", "--lan"))
    try:
        emu.ship(con)
        s0 = emu.start_daemon(con)
        eths = [i["name"] for i in emu.pomctl(con, "interfaces")
                .get("interfaces", []) if i["kind"] == "ethernet"]
        wall = "end0" if "end0" in eths else (eths[0] if eths else None)
        victim = "end1" if "end1" in eths else (eths[1] if len(eths) > 1 else None)
        check("the core starts and both Ethernet ports are present",
              bool(s0 and s0.get("ok")) and wall and victim and wall != victim,
              f"status={s0} ethernets={eths}")

        # an engagement that authorises the target network 10.0.0.0/24
        emu.pomctl(con, "engagement-open --name wired-job --authz SOW-1")
        emu.pomctl(con, "scope-add allow net 10.0.0.0/24")

        # the transmit gate refuses an out-of-scope target, on the device
        emu.pomctl(con, f"module configure inline-bridge --wall {wall} "
                        f"--victim {victim} --net 192.168.99.0/24")
        refused = emu.pomctl(con, "module start inline-bridge")
        check("the core refuses an out-of-scope target network (the gate)",
              refused.get("ok") is False and "scope" in str(refused.get("error", "")),
              f"refused={refused}")

        # in scope: the bridge comes up
        emu.pomctl(con, f"module configure inline-bridge --net 10.0.0.0/24")
        started = emu.pomctl(con, "module start inline-bridge")
        br = con.run("ip -o link show pombr0 2>/dev/null", 15) or []
        e0 = con.run(f"ip -o link show {wall} 2>/dev/null", 15) or []
        e1 = con.run(f"ip -o link show {victim} 2>/dev/null", 15) or []
        enslaved = any("master pombr0" in x for x in e0) \
            and any("master pombr0" in x for x in e1)
        check("an in-scope start builds the bridge with both ports enslaved",
              started.get("ok") and any("pombr0" in x for x in br) and enslaved,
              f"started={started} br={br} e0={e0} e1={e1}")

        fwd = con.run("cat /sys/class/net/pombr0/bridge/group_fwd_mask 2>/dev/null",
                      15) or []
        try:
            mask = int(fwd[-1].strip(), 0) if fwd else 0
        except ValueError:
            mask = 0
        check("EAPOL is forwarded across the bridge (group_fwd_mask bit 3)",
              mask & 8 == 8, f"group_fwd_mask={fwd}")

        # a frame on the victim side is learnt as the victim's MAC. The victim
        # side must stay connected (carrier up) while we look, so the bridge
        # port stays forwarding and keeps what it learnt.
        inj = Injector(d / "lan.sock", victim_frame())
        inj.start()
        vm = None
        for _ in range(15):
            time.sleep(1)
            vm = emu.pomctl(con, "bridge").get("status", {}).get("victim_mac")
            if vm:
                break
        inj.stop()
        check("a frame on the victim side is learnt as the victim's MAC",
              vm == VICTIM_MAC, f"victim_mac={vm} err={inj.error}")

        # stop tears the bridge down
        emu.pomctl(con, "module stop inline-bridge")
        gone = con.run("ip -o link show pombr0 2>/dev/null; echo @done", 15) or []
        check("stop tears the bridge down",
              not any("pombr0" in x for x in gone if "@done" not in x),
              f"after_stop={gone}")

        dt = int(time.time() - t0)
        print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
              f"6 checks, {dt}s")
        return 1 if check.failed else 0
    finally:
        emu.stop(name)
        if not args.keep and d.is_dir() and d.name.startswith("pombridge-"):
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
