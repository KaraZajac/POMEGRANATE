#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the installer (no emulator, no root).

    tests/install_unit.py

packaging/install.sh lays POMEGRANATE down on a Flipper One: the core package,
the pomegranated/pomctl launchers, and the systemd service. These checks stage
it into a DESTDIR (so nothing touches the real system and no root is needed) and
assert the tree, the generated launchers (runtime PYTHONPATH baked in), the unit
(ExecStart rewritten to the real launcher, the Runtime/State directories), that
the staged package actually runs, that a custom BINDIR is honoured, that a
re-run is idempotent, and that --uninstall removes the files but keeps the
engagement state. Standard library only; well under a second.
"""
import os
import pathlib
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parent.parent
INSTALL = REPO / "packaging" / "install.sh"


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


def run(args, destdir, extra_env=None):
    """run install.sh with DESTDIR set; return the CompletedProcess."""
    env = dict(os.environ)
    env["DESTDIR"] = str(destdir)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(["sh", str(INSTALL), *args], env=env,
                          capture_output=True, text=True)


def run_pkg(prefix, module, *args):
    """run the staged package with PYTHONPATH at the staged prefix."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(prefix)
    return subprocess.run([sys.executable, "-m", module, *args], env=env,
                          capture_output=True, text=True)


def main():
    c = Checks()

    c("install.sh is present", INSTALL.is_file(), str(INSTALL))

    stage = pathlib.Path(tempfile.mkdtemp(prefix="pom-install-"))
    prefix = stage / "opt" / "pomegranate"          # default PREFIX under DESTDIR
    bindir = stage / "usr" / "local" / "bin"
    unit = stage / "etc" / "systemd" / "system" / "pomegranate.service"
    statedir = stage / "var" / "lib" / "pomegranate"

    r = run([], stage)
    c("a staged install exits 0 and skips systemd",
      r.returncode == 0 and "systemd step skipped" in (r.stdout + r.stderr),
      f"rc={r.returncode} err={r.stderr.strip()}")

    # the package tree and the panel app land under the prefix
    c("the core package is installed under the prefix",
      (prefix / "pomegranate" / "daemon.py").is_file()
      and (prefix / "pomegranate" / "__init__.py").is_file()
      and (prefix / "pomegranate" / "webui.html").is_file())
    c("the panel app is staged beside the package",
      (prefix / "apps" / "panel.fap.py").is_file())
    c("no __pycache__ is copied into the install",
      not list(prefix.rglob("__pycache__")))

    # the launchers: executable, with the runtime PYTHONPATH (the prefix) baked in
    pomd, pomc = bindir / "pomegranated", bindir / "pomctl"
    c("both launchers exist and are executable",
      pomd.is_file() and pomc.is_file()
      and (pomd.stat().st_mode & 0o111) and (pomc.stat().st_mode & 0o111))
    dtext, ctext = pomd.read_text(), pomc.read_text()
    c("the launchers bake PYTHONPATH=/opt/pomegranate and the right module",
      'PYTHONPATH="/opt/pomegranate' in dtext and "-m pomegranate " in dtext
      and 'PYTHONPATH="/opt/pomegranate' in ctext and "-m pomegranate.cli " in ctext,
      "launcher body unexpected")

    # the unit: ExecStart rewritten to the real launcher, dirs declared
    ut = unit.read_text() if unit.is_file() else ""
    c("the systemd unit is installed with ExecStart and the managed dirs",
      "ExecStart=/usr/local/bin/pomegranated" in ut
      and "RuntimeDirectory=pomegranate" in ut
      and "StateDirectory=pomegranate" in ut
      and "WantedBy=multi-user.target" in ut,
      f"unit=\n{ut}")

    c("the state directory is created", statedir.is_dir())

    # the staged package actually runs (the import path and the launchers' module)
    h = run_pkg(prefix, "pomegranate.cli", "--help")
    c("the staged pomctl runs (--help exits 0)",
      h.returncode == 0 and "pomctl" in h.stdout, f"rc={h.returncode}")
    v = run_pkg(prefix, "pomegranate", "--version")
    c("the staged pomegranated runs (--version exits 0)",
      v.returncode == 0 and "pomegranated" in (v.stdout + v.stderr),
      f"rc={v.returncode} out={(v.stdout + v.stderr).strip()}")

    # a custom BINDIR flows into both the launcher location and the unit ExecStart
    stage2 = pathlib.Path(tempfile.mkdtemp(prefix="pom-install2-"))
    r2 = run(["--bindir", "/usr/bin"], stage2)
    unit2 = (stage2 / "etc" / "systemd" / "system" / "pomegranate.service")
    c("a custom --bindir flows into the launcher path and the unit",
      r2.returncode == 0
      and (stage2 / "usr" / "bin" / "pomegranated").is_file()
      and "ExecStart=/usr/bin/pomegranated" in unit2.read_text(),
      f"rc={r2.returncode}")

    # idempotent: a second install over the first is clean and leaves it present
    r3 = run([], stage)
    c("a re-run is idempotent",
      r3.returncode == 0 and (prefix / "pomegranate" / "daemon.py").is_file())

    # uninstall removes the files but keeps the engagement state
    (statedir / "token").write_text("x")            # pretend state exists
    r4 = run(["--uninstall"], stage)
    c("uninstall removes package, launchers and unit",
      r4.returncode == 0 and not prefix.exists()
      and not pomd.exists() and not pomc.exists() and not unit.exists())
    c("uninstall keeps the engagement state",
      statedir.is_dir() and (statedir / "token").is_file())

    # tidy up
    for d in (stage, stage2):
        subprocess.run(["rm", "-rf", str(d)])

    n = 14
    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed, {n} checks")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
