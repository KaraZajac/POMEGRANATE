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
import re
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
HTTP_PORT = 8730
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


# --- the HTTP transport, for the management-interface checks -------------

def token(con):
    """the daemon's API token, read over the trusted local socket"""
    r = pomctl(con, "token")
    return r.get("token") if r.get("ok") else None


def pomctl_http(con, addr, args, tok=None, timeout=30):
    """run ``pomctl --http @addr [...] @args`` in the guest; parse the reply.
    The ``--token=`` form is used so a token beginning with ``-`` still parses."""
    auth = f"--token={tok} " if tok else ""
    out = con.run(f"{_PY} -m pomegranate.cli --http {addr} {auth}--json {args}",
                  timeout) or []
    for line in out:
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line)
            except ValueError:
                pass
    return {"ok": False, "_raw": " | ".join(out)}


def ifup_addr(con, iface, cidr):
    """give @iface a static address and bring it up, in the guest — taking it
    out of NetworkManager's hands first, so NM does not later flush the address
    (NM manages the wired ports and will reconcile a manually-added one away)."""
    con.run(f"sudo nmcli dev set {iface} managed no 2>/dev/null; "
            f"sudo ip addr add {cidr} dev {iface} 2>/dev/null; "
            f"sudo ip link set {iface} up; echo done", 20)


def add_dummy(con, iface):
    """create a dummy interface @iface in the guest and bring it up (loading
    the dummy module first; ``ip link add`` does not always autoload it)"""
    con.run(f"sudo modprobe dummy 2>/dev/null; "
            f"sudo ip link add {iface} type dummy 2>/dev/null; "
            f"sudo ip link set {iface} up; echo done", 20)


def nft(con, args, timeout=20):
    """run ``nft @args`` in the guest (as root); return the output lines"""
    return con.run(f"sudo nft {args} 2>&1", timeout) or []


def ip(con, args, timeout=20):
    """run ``ip @args`` in the guest (as root); return the output lines"""
    return con.run(f"sudo ip {args} 2>&1", timeout) or []


def ipfwd(con, timeout=10):
    """net.ipv4.ip_forward in the guest, as a string ("0"/"1"), or '' """
    out = con.run("cat /proc/sys/net/ipv4/ip_forward 2>/dev/null", timeout) or []
    return out[0].strip() if out else ""


def start_medium(name, log_path, *args):
    """start FlipperOneEmu's wifi_air.py as the shared-air medium for device
    @name, on the host; return the Popen (terminate it when done). Logs to
    @log_path. Used by the tests that need traffic on the air (a client that
    joins a rogue AP, say)."""
    f = open(log_path, "w")
    try:
        return subprocess.Popen(
            [sys.executable, str(_EMU / "scripts" / "wifi_air.py"), "-n", name,
             *args], stdout=f, stderr=subprocess.STDOUT)
    finally:
        f.close()                       # the child keeps its own dup of the fd


def ship_text(con, text, name):
    """write @text into the guest as /tmp/<name> (base64 over the console);
    return its guest path"""
    blob = base64.b64encode(text.encode()).decode()
    con.run(f"rm -f /tmp/{name}.b64", 30)
    for k in range(0, len(blob), 2000):
        con.run(f"echo {blob[k:k + 2000]} >> /tmp/{name}.b64", 30)
    con.run(f"base64 -d /tmp/{name}.b64 > /tmp/{name}", 30)
    return f"/tmp/{name}"


def wifi_iface(con):
    """the MT7921's interface name (MAC-derived, e.g. wlx000ce7464f02)"""
    out = con.run("ls /sys/class/ieee80211/phy0/device/net/ 2>/dev/null | "
                  "head -1", 15) or []
    return out[0].strip() if out and out[0].strip() else "wlan0"


def add_monitor(con, iface="mon0", channel=None):
    """put the MT7921 into monitor mode as @iface (as FlipCTL's wifi-monitor
    claim does: NM off, phy down, a monitor vif up). Return True if it is up."""
    w = wifi_iface(con)
    cmd = (f"sudo rfkill unblock wifi; sudo nmcli dev set {w} managed no "
           f"2>/dev/null; sudo ip link set {w} down; sudo iw phy phy0 interface "
           f"add {iface} type monitor flags control otherbss 2>&1; sudo ip link "
           f"set {iface} up; ")
    if channel is not None:
        cmd += f"sudo iw dev {iface} set channel {channel}; "
    cmd += f"iw dev {iface} info | grep -o 'type monitor'"
    return "type monitor" in (con.run(cmd, 60) or [])


def set_channel(con, channel, iface="mon0"):
    """tune the monitor @iface to @channel"""
    con.run(f"sudo iw dev {iface} set channel {channel} 2>&1; echo done", 20)


def http_probe(con, addr, path="/health", timeout=20):
    """GET @path from @addr in the guest; return the HTTP status as an int, or
    the exception class name (e.g. 'ConnectionRefusedError') if it did not
    connect at all."""
    host, _, port = addr.partition(":")
    port = port or str(HTTP_PORT)
    prog = (f"import http.client as h; c=h.HTTPConnection('{host}',{port},"
            f"timeout=5); c.request('GET','{path}'); "
            f"print('STATUS', c.getresponse().status)")
    out = con.run(f'python3 -c "{prog}" 2>&1 || true', timeout) or []
    text = " ".join(out)
    m = re.search(r"STATUS (\d+)", text)
    if m:
        return int(m.group(1))
    m = re.search(r"(\w*Error)", text)
    return m.group(1) if m else (text or "no-output")
