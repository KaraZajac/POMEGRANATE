#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the FlipCTL app-channel builder (no emulator).

    tests/channel_unit.py

packaging/build-channel.py assembles POMEGRANATE's own FlipCTL channel — the
panel app plus a generated apps.toml (FlipCTL's catalogue format) that points at
it with its content hash and size. These checks build a channel into a temp dir
and assert: the panel app is copied verbatim; the apps.toml is valid TOML with
the expected app entry (name / path / runtime / version / url from --base-url);
the sha256 and size in the manifest MATCH the app bytes (so a fetch verifies);
the default version is the package version; and a re-build is idempotent.
Standard library only (tomllib); well under a second.
"""
import hashlib
import pathlib
import re
import subprocess
import sys
import tempfile
import tomllib

REPO = pathlib.Path(__file__).resolve().parent.parent
BUILDER = REPO / "packaging" / "build-channel.py"
PANEL = REPO / "apps" / "panel.fap.py"


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


def build(out, *extra):
    return subprocess.run([sys.executable, str(BUILDER), "--out", str(out),
                           *extra], capture_output=True, text=True)


def main():
    c = Checks()
    panel_bytes = PANEL.read_bytes()
    panel_sha = hashlib.sha256(panel_bytes).hexdigest()

    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp) / "channel"
        r = build(out, "--base-url", "https://ch.example/pom", "--version", "9.9.9")
        c("the builder runs and reports the channel",
          r.returncode == 0 and "channel built" in r.stdout,
          f"rc={r.returncode} err={r.stderr.strip()}")

        c("the panel app is copied into the channel, verbatim",
          (out / "panel.fap.py").is_file()
          and (out / "panel.fap.py").read_bytes() == panel_bytes)

        toml_path = out / "apps.toml"
        c("the apps.toml exists and is valid TOML with one app",
          toml_path.is_file()
          and len(tomllib.loads(toml_path.read_text()).get("app", [])) == 1,
          "apps.toml missing or not one [[app]]")

        app = tomllib.loads(toml_path.read_text())["app"][0]
        c("the app entry has the FlipCTL fields (name/path/runtime/version)",
          app["name"] == "POMEGRANATE"
          and app["path"] == "POMEGRANATE/panel.fap.py"
          and app["runtime"] == "py" and app["version"] == "9.9.9",
          f"app={app}")
        c("the url is the base-url plus the app file",
          app["url"] == "https://ch.example/pom/panel.fap.py", f"url={app['url']}")

        # the integrity a fetch checks: manifest sha256 + size match the app bytes
        c("the manifest sha256 and size match the app bytes (a fetch verifies)",
          app["sha256"] == panel_sha and app["size"] == len(panel_bytes)
          and app["sha256"] == hashlib.sha256(
              (out / "panel.fap.py").read_bytes()).hexdigest(),
          f"sha={app['sha256'][:12]} size={app['size']}")

        c("the app needs the py runtime, is not itself a provider, and the "
          "direct-fetch recipe is documented",
          app.get("runtime") == "py" and "provides" not in app
          and "fo_app.py fetch" in toml_path.read_text())

        # re-build is idempotent (same bytes out)
        before = toml_path.read_bytes()
        r2 = build(out, "--base-url", "https://ch.example/pom", "--version", "9.9.9")
        c("a re-build is idempotent",
          r2.returncode == 0 and toml_path.read_bytes() == before)

    # the default version is the package version
    ver = re.search(r'__version__\s*=\s*["\']([^"\']+)["\']',
                    (REPO / "pomegranate" / "__init__.py").read_text()).group(1)
    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp) / "ch"
        build(out, "--base-url", "https://x/y")
        app = tomllib.loads((out / "apps.toml").read_text())["app"][0]
        c("the default version is the package version",
          app["version"] == ver, f"version={app['version']} pkg={ver}")

    n = 9
    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed, {n} checks")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
