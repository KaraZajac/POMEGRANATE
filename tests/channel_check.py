#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks POMEGRANATE's own FlipCTL channel installs on a Flipper One.

    tests/channel_check.py [--keep]

Builds the channel (packaging/build-channel.py), serves it over HTTP on this
PC's loopback, boots FlipperOneEmu with networking, and installs the panel from
our channel the way FlipCTL's App Manager fetches a file — `fo_app.py fetch`
with the url, SHA-256 and size from our own apps.toml, through passt's gateway
(@gw). It proves the served channel artifact installs on the device and that the
integrity metadata in our manifest is correct (the fetch verifies it, and a
tampered hash is refused).

(The emulator's fo_app.py reads only FlipCTL's official catalogue URL, so
consuming our apps.toml *as a catalogue* on the device is not exercised here —
that needs a custom-catalogue option in FlipperOneEmu. See docs/PACKAGING.md.)

Needs a Flipper OS build in the emulator (scripts/fetch_os.py) and networking.
Standard library only; one guest, torn down afterwards unless you pass --keep.
"""
import argparse
import functools
import http.server
import os
import pathlib
import shutil
import subprocess
import sys
import threading
import time
import tomllib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import emu                                           # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
BUILDER = REPO / "packaging" / "build-channel.py"


class _Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):                      # no access-log spam
        pass


def serve(directory):
    """serve @directory on 127.0.0.1 (the guest reaches it via @gw); return
    (server, port)."""
    handler = functools.partial(_Quiet, directory=str(directory))
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true", help="keep the device afterwards")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()

    # build the channel into a temp dir and read its own manifest
    chan = pathlib.Path("/tmp") / f"pom-channel-{os.getpid()}"
    subprocess.run([sys.executable, str(BUILDER), "--out", str(chan),
                    "--base-url", "http://channel.local"], check=True,
                   capture_output=True)
    app = tomllib.loads((chan / "apps.toml").read_text())["app"][0]
    sha, size = app["sha256"], app["size"]

    srv, port = serve(chan)
    fo = (emu.EMU_ROOT / "scripts" / "fo_app.py").read_text()

    name = f"pomchan-{os.getpid()}"
    d, con = emu.boot(name, flags=("--net",))
    try:
        emu.ship_text(con, fo, "fo_app.py")
        url = f"http://@gw:{port}/panel.fap.py"

        # 1. the panel installs from our served channel (url + sha + size)
        out = con.run(f"python3 /tmp/fo_app.py fetch {url} "
                      f"POMEGRANATE/panel.fap.py {sha} {size}; echo @rc $?", 120) or []
        check("the panel installs from our channel via fo_app.py fetch",
              any(x.startswith("installed:") for x in out) and "@rc 0" in out,
              f"out={out}")

        # 2. fo_app.py list shows it under ~/Apps
        lst = con.run("python3 /tmp/fo_app.py list", 30) or []
        check("the installed panel is listed under ~/Apps",
              any("POMEGRANATE/panel.fap.py" in x for x in lst), f"list={lst}")

        # 3. the on-device bytes match our manifest hash (end-to-end integrity)
        dev_sha = con.run("sha256sum \"$HOME/Apps/POMEGRANATE/panel.fap.py\" "
                          "2>/dev/null | cut -d' ' -f1", 30) or []
        check("the installed bytes match the manifest SHA-256",
              dev_sha and dev_sha[-1].strip() == sha,
              f"device={dev_sha} manifest={sha[:16]}")

        # 4. a tampered hash is refused (the fetch verifies integrity)
        bad = sha[:-1] + ("0" if sha[-1] != "0" else "1")
        btm = con.run(f"python3 /tmp/fo_app.py fetch {url} "
                      f"POMEGRANATE/bad.fap.py {bad} {size}; echo @rc $?", 120) or []
        absent = con.run("test -e \"$HOME/Apps/POMEGRANATE/bad.fap.py\" "
                         "&& echo THERE || echo ABSENT", 20) or []
        check("a tampered hash is refused and no file is left behind",
              "@rc 0" not in btm and "ABSENT" in absent,
              f"btm={btm} absent={absent}")

        dt = int(time.time() - t0)
        print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
              f"4 checks, {dt}s")
        return 1 if check.failed else 0
    finally:
        srv.shutdown()
        emu.stop(name)
        shutil.rmtree(chan, ignore_errors=True)
        if not args.keep and d.is_dir() and d.name.startswith("pomchan-"):
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
