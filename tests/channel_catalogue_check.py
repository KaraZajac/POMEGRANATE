#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks installing the panel from POMEGRANATE's own channel as a catalogue.

    tests/channel_catalogue_check.py [--keep]

FlipCTL can now be pointed at another catalogue than its own (FlipperOneEmu
`app install NAME --catalogue URL|PATH`, i.e. fo_app.py's `catalogue NAME URL`).
This serves POMEGRANATE's built channel (packaging/build-channel.py, a relative
url) on this PC's loopback, boots a Flipper One with networking, and installs the
panel from our `apps.toml` as a catalogue: fo_app reads our catalogue, resolves
the app's url beside it, fetches the Python Runtime it needs from FlipCTL's own
catalogue, and installs the panel — the own-channel distribution end to end, the
piece `channel_check` could not drive before (it fetched the app directly).

Needs a Flipper OS build (scripts/fetch_os.py) and networking (the runtime is
fetched from FlipCTL's catalogue). Standard library only.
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
import emu                                             # noqa: E402

BUILDER = emu.REPO / "packaging" / "build-channel.py"


class _Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


def serve(directory):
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
    chan = pathlib.Path("/tmp") / f"pom-catchan-{os.getpid()}"
    subprocess.run([sys.executable, str(BUILDER), "--out", str(chan),
                    "--base-url", "."], check=True, capture_output=True)
    app = tomllib.loads((chan / "apps.toml").read_text())["app"][0]
    srv, port = serve(chan)
    fo = (emu.EMU_ROOT / "scripts" / "fo_app.py").read_text()

    name = f"pomcat-{os.getpid()}"
    d, con = emu.boot(name, flags=("--net",))
    try:
        emu.ship_text(con, fo, "fo_app.py")
        url = f"http://@gw:{port}/apps.toml"

        # install the panel from our catalogue (the runtime comes from FlipCTL's)
        out = con.run(f"python3 /tmp/fo_app.py catalogue POMEGRANATE {url} 2>&1; "
                      f"echo @rc $?", 900) or []
        installed = any("installed: POMEGRANATE/panel.fap.py" in x for x in out)
        check("FlipCTL installs the panel from our apps.toml as a catalogue",
              installed and "@rc 0" in out, f"out={out[-6:]}")

        lst = con.run("python3 /tmp/fo_app.py list", 30) or []
        dev_sha = con.run("sha256sum \"$HOME/Apps/POMEGRANATE/panel.fap.py\" "
                          "2>/dev/null | cut -d' ' -f1", 30) or []
        check("the panel is installed under ~/Apps, its bytes our manifest's",
              any("POMEGRANATE/panel.fap.py" in x for x in lst)
              and dev_sha and dev_sha[-1].strip() == app["sha256"],
              f"list={lst} sha={dev_sha} manifest={app['sha256'][:16]}")

        dt = int(time.time() - t0)
        print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
              f"2 checks, {dt}s")
        return 1 if check.failed else 0
    finally:
        srv.shutdown()
        emu.stop(name)
        shutil.rmtree(chan, ignore_errors=True)
        if not args.keep and d.is_dir() and d.name.startswith("pomcat-"):
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
