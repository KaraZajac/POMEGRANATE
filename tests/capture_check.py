#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks handshake / PMKID capture end to end on running Flipper Ones.

    tests/capture_check.py [--keep]

Two emulated Flipper Ones share one air (`run --wifi-air`, a bare relay between
them). One injects a synthetic WPA handshake — a beacon for CaptureTest, then
message 1 (with a PMKID) and message 2 — from a monitor interface. The other
runs pomegranated with the capture module on the audit radio, and must pick the
PMKID and the 4-way handshake off the air, write them in hashcat 22000 format,
and stamp them into the engagement log by content hash. (The emulator's own
handshake is only visible to the two parties; a third-party capture is tested by
injecting one, as the red/blue test injects its attacks.)

Needs a Flipper OS build (scripts/fetch_os.py). Standard library only.
"""
import argparse
import os
import pathlib
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import emu                                             # noqa: E402
import capture_unit as cu                              # noqa: E402  (frames)

ok = lambda r: r.get("ok") is True                     # noqa: E731

_frames = ", ".join(repr((cu.RT + f).hex())
                    for f in (cu.beacon(), cu.m1(), cu.m2()))
INJECTOR = f"""import socket, time
F = [bytes.fromhex(h) for h in [{_frames}]]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind(("mon0", 0))
end = time.time() + 14
while time.time() < end:
    for f in F:
        try: s.send(f)
        except OSError: pass
    time.sleep(0.3)
print("INJECTED")
"""


def launch(name):
    d = emu.EMU_ROOT / "devices" / name
    if d.exists():
        sys.exit(f"{d} exists already")
    run = [sys.executable, str(emu.LAUNCHER), "run", "-n", name, "--detach",
           "--linux", "--wifi-air", "--kernel-args",
           "systemd.mask=serial-getty@flipserial0.service"]
    if subprocess.run(run).returncode:
        sys.exit(f"{name} did not start")
    return d


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    A, B = f"pomcap-{os.getpid()}", f"pomsta-{os.getpid()}"
    dA, dB = launch(A), launch(B)                      # both boot concurrently
    conA, conB = emu.Console(dA / "linux.sock"), emu.Console(dB / "linux.sock")
    medium = None
    try:
        if not (conA.ready(600) and conB.ready(600)):
            sys.exit("a guest console did not come up")
        medium = emu.start_medium(A, dA / "wifi-air.log", "-n", B,
                                  "--no-beacon", "--no-clients")
        emu.ship(conA)
        s0 = emu.start_daemon(conA)
        mods = emu.pomctl(conA, "modules")
        cap = next((m for m in mods.get("modules", [])
                    if m["name"] == "capture"), None)
        check("capture is listed: red, transmits nothing, needs an audit radio",
              bool(s0 and ok(s0)) and cap is not None and cap["side"] == "red"
              and cap["transmits"] is False and cap["interfaces"] == ["audit"],
              f"modules={mods} log={emu.daemon_log(conA)}")

        wifi = [i["name"] for i in
                emu.pomctl(conA, "interfaces").get("interfaces", [])
                if i["kind"] == "wifi"]
        if not wifi:
            check("a Wi-Fi radio is present to audit", False)
        else:
            emu.pomctl(conA, f"set-role {wifi[0]} audit")
            emu.pomctl(conA, "engagement-open --name capture --operator me "
                             "--authz SOW-CAP")
            emu.pomctl(conA, "module configure capture --channel 6")
            start = emu.pomctl(conA, "module start capture")
            st = (start.get("module") or {}).get("status", {})
            check("capture starts on the audit radio, in monitor mode on "
                  "channel 6",
                  ok(start) and st.get("running") is True and st.get("iface")
                  and st.get("channel") == 6, f"start={start}")

            # the other device injects the handshake while A captures
            emu.add_monitor(conB, "mon0", channel=6)
            inj = emu.ship_text(conB, INJECTOR, "inject.py")
            conB.run(f"sudo python3 {inj}", 40)

            caps = {}
            for _ in range(8):
                r = emu.pomctl(conA, "capture")
                caps = r.get("status", {})
                if caps.get("pmkids", 0) and caps.get("handshakes", 0):
                    break
                time.sleep(2)
            got = {c["kind"]: c for c in
                   emu.pomctl(conA, "capture").get("captures", [])}
            check("a PMKID is captured off the air (CaptureTest), in 22000 "
                  "format",
                  caps.get("pmkids", 0) >= 1 and "pmkid" in got and
                  got["pmkid"]["essid"] == cu.SSID and
                  got["pmkid"]["ap"] == cu.AP and
                  got["pmkid"]["line"].startswith("WPA*01*"),
                  f"status={caps} caps={got}")
            check("the 4-way handshake is captured (ANonce + MIC), in 22000 "
                  "format",
                  caps.get("handshakes", 0) >= 1 and "handshake" in got and
                  got["handshake"]["line"].startswith("WPA*02*") and
                  cu.ANONCE.hex() in got["handshake"]["line"],
                  f"status={caps} caps={got}")

            f22 = "\n".join(conA.run(
                "sudo cat /var/lib/pomegranate/captures/wifi.22000 "
                "2>/dev/null", 20) or [])
            check("both captures are written to the 22000 file",
                  "WPA*01*" in f22 and "WPA*02*" in f22, f22[:200])

            events = [row for row in emu.pomctl(conA, "log").get("log", [])
                      if row.get("event") == "capture"]
            check("the engagement log records the captures by content hash",
                  any(e.get("kind") == "pmkid" and e.get("hash")
                      for e in events) and
                  any(e.get("kind") == "handshake" for e in events), events)

            stop = emu.pomctl(conA, "module stop capture")
            gone = conA.run("sudo iw dev pomcap0 info 2>&1; echo rc=$?",
                            20) or []
            check("stopping capture removes the monitor interface",
                  ok(stop) and any("rc=" in x and not x.endswith("rc=0")
                                   for x in gone), f"stop={stop} iw={gone}")
    finally:
        if medium:
            medium.terminate()
        for name in (A, B):
            emu.stop(name)
    if not args.keep:
        import shutil
        for d in (dA, dB):
            if d.is_dir() and (d.name.startswith("pomcap-") or
                               d.name.startswith("pomsta-")):
                shutil.rmtree(d, ignore_errors=True)
    print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
          f"{time.time() - t0:.0f} s")
    return 1 if check.failed else 0


if __name__ == "__main__":
    sys.exit(main())
