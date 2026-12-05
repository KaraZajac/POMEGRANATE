#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Build POMEGRANATE's own FlipCTL app channel.

The on-device panel (``apps/panel.fap.py``) is a FlipCTL app. FlipCTL installs
apps from a catalogue: an ``apps.toml`` index (the format FlipCTL's own
catalogue uses — ``flipperdevices/flipctl-apps``, an array of ``[[app]]`` tables
with name / path / url / sha256 / size and an optional runtime). This assembles
*our own* channel — a directory holding the panel app and a generated
``apps.toml`` that points at it with its content hash and size — for when the
official catalogue will not carry offensive tooling. Host the directory
anywhere; point the FlipCTL App Manager at the ``apps.toml``, or fetch the app
directly (see docs/PACKAGING.md).

    packaging/build-channel.py [--out DIR] [--base-url URL] [--version V]

The Python Runtime the panel needs (``provides = "py"``) comes from FlipCTL's
own catalogue; our channel carries only the app. Standard library only.
"""
import argparse
import hashlib
import pathlib
import re
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
PANEL = REPO / "apps" / "panel.fap.py"


def pkg_version():
    text = (REPO / "pomegranate" / "__init__.py").read_text()
    m = re.search(r'__version__\s*=\s*["\']([^"\']+)["\']', text)
    return m.group(1) if m else "0"


def build(out, base_url, version):
    if not PANEL.is_file():
        sys.exit(f"no panel app at {PANEL}")
    out = pathlib.Path(out)
    out.mkdir(parents=True, exist_ok=True)

    data = PANEL.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    size = len(data)
    (out / "panel.fap.py").write_bytes(data)                # the app, verbatim

    # a relative url ("." / "") resolves beside the apps.toml wherever it is
    # served (urljoin) — what a local `--catalogue PATH` install needs; an
    # absolute base-url is for a channel hosted at a known URL.
    url = ("panel.fap.py" if base_url in (".", "", None)
           else base_url.rstrip("/") + "/panel.fap.py")
    apps_toml = f'''\
# POMEGRANATE's own FlipCTL app channel.
#
# Point the FlipCTL App Manager at this apps.toml, or fetch the app directly
# (fo_app.py fetch {url} POMEGRANATE/panel.fap.py {sha} {size}).
# The Python Runtime (provides = "py") is fetched from FlipCTL's own catalogue;
# this channel carries only the app. See docs/PACKAGING.md.

[[app]]
name = "POMEGRANATE"
path = "POMEGRANATE/panel.fap.py"
url = "{url}"
sha256 = "{sha}"
size = {size}
runtime = "py"
version = "{version}"
'''
    (out / "apps.toml").write_text(apps_toml)
    print(f"channel built: {out}")
    print(f"  panel.fap.py  {size} bytes  sha256 {sha[:16]}...")
    print(f"  apps.toml     url {url}  runtime py  version {version}")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default=str(REPO / "dist" / "channel"),
                    help="output directory (default: dist/channel)")
    ap.add_argument("--base-url", default="@gw",
                    help="where the channel will be served from; the app url is "
                         "<base-url>/panel.fap.py. Default '@gw' (the emulator's "
                         "host, for testing); pass your real host for a release.")
    ap.add_argument("--version", default=None,
                    help="app version (default: the package version)")
    args = ap.parse_args(argv)
    build(args.out, args.base_url, args.version or pkg_version())
    return 0


if __name__ == "__main__":
    sys.exit(main())
