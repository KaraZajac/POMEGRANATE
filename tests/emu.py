# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Booting FlipperOneEmu and driving a guest, for POMEGRANATE's tests.

POMEGRANATE is developed against FlipperOneEmu: the integration tests boot the
emulated Flipper One and run pomegranated inside it. This module locates the
emulator checkout, reuses its console harness (``smoke_test``, ``linux_check``)
and ships this package into the guest.

Point it at the emulator with ``$POMEGRANATE_EMU``; otherwise it looks for a
``FlipperOneEmu`` (or ``FlipperEmu``) checkout beside this repository.
"""
import base64
import io
import json
import os
import pathlib
import subprocess
import sys
import tarfile
import time

REPO = pathlib.Path(__file__).resolve().parent.parent


def emu_root():
    cands = []
    if os.environ.get("POMEGRANATE_EMU"):
        cands.append(pathlib.Path(os.environ["POMEGRANATE_EMU"]))
    cands += [REPO.parent / "FlipperOneEmu", REPO.parent / "FlipperEmu"]
    for c in cands:
        if (c / "flipperoneemu").exists():
            return c.resolve()
    raise SystemExit("FlipperOneEmu not found: set $POMEGRANATE_EMU to the "
                     "emulator checkout")


_EMU = emu_root()
sys.path.insert(0, str(_EMU / "scripts"))
import smoke_test as st                              # noqa: E402
from linux_check import Console, os_build            # noqa: E402

LAUNCHER = st.LAUNCHER
EMU_ROOT = st.ROOT


def have_os():
    """is a Flipper OS build fetched (scripts/fetch_os.py)?"""
    return os_build() is not None


def boot(name, flags=("--wifi-air",), timeout=600):
    """start a detached Linux device @name with @flags; return (dir, Console)
    once its console answers."""
    d = EMU_ROOT / "devices" / name
    if d.exists():
        raise SystemExit(f"{d} exists already")
    run = [sys.executable, str(LAUNCHER), "run", "-n", name, "--detach",
           "--linux", *flags, "--kernel-args",
           "systemd.mask=serial-getty@flipserial0.service"]
    if subprocess.run(run).returncode:
        raise SystemExit("the device did not start")
    con = Console(d / "linux.sock")
    if not con.ready(timeout):
        raise SystemExit("the guest console did not come up")
    return d, con


def stop(name):
    subprocess.run([sys.executable, str(LAUNCHER), "stop", "-n", name],
                   stdout=subprocess.DEVNULL)


def _no_pycache(ti):
    if "__pycache__" in ti.name or ti.name.endswith(".pyc"):
        return None
    return ti


def push_tree(con, src, dest):
    """pack directory @src and extract it under @dest in the guest; return the
    path of the extracted directory (``@dest/<basename of src>``)."""
    src = pathlib.Path(src)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        tar.add(str(src), arcname=src.name, filter=_no_pycache)
    blob = base64.b64encode(buf.getvalue()).decode()
    con.run("rm -f /tmp/pom.tgz.b64", 30)
    for k in range(0, len(blob), 2000):
        con.run(f"echo {blob[k:k + 2000]} >> /tmp/pom.tgz.b64", 30)
    con.run(f"sudo mkdir -p {dest} && base64 -d /tmp/pom.tgz.b64 | "
            f"sudo tar xzf - -C {dest}", 60)
    return f"{dest.rstrip('/')}/{src.name}"


# --- running the core service inside the guest, and driving pomctl -------

OPT = "/opt"
STATE = "/var/lib/pomegranate"
SOCK = "/run/pomegranate/api.sock"
_PY = f"sudo env PYTHONPATH={OPT} python3"
_DAEMON = (f"sudo setsid env PYTHONPATH={OPT} python3 -m pomegranate "
           f"--sock {SOCK} --state-dir {STATE}")


def ship(con):
    """ship the pomegranate package into the guest, under /opt"""
    return push_tree(con, REPO / "pomegranate", OPT)


def pomctl(con, args, timeout=30):
    """run ``pomctl --json @args`` in the guest; return the parsed reply"""
    out = con.run(f"{_PY} -m pomegranate.cli --sock {SOCK} --json {args}",
                  timeout) or []
    for line in out:
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line)
            except ValueError:
                pass
    return {"ok": False, "_raw": " | ".join(out)}


def start_daemon(con):
    """start pomegranated in the guest; return its status once it answers"""
    con.run(f"sudo rm -f {SOCK}; {_DAEMON} </dev/null >/tmp/pomd.log 2>&1 & "
            f"echo up", 20)
    for _ in range(30):
        time.sleep(1)
        r = pomctl(con, "status")
        if r.get("ok"):
            return r
    return None


def stop_daemon(con, pid):
    con.run(f"sudo kill {pid} 2>/dev/null; sleep 1; echo done", 20)


def daemon_log(con):
    return " / ".join(con.run("tail -n 5 /tmp/pomd.log 2>/dev/null", 15) or [])
