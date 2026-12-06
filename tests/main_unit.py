#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the core service's entry point (no emulator).

    tests/main_unit.py

`python -m pomegranate` runs daemon.main(). This covers its argument parsing
(--version, --help, an unknown flag) and that valid arguments build the Daemon
with those values and then serve — with Daemon stubbed so nothing binds a socket
— plus that pomegranate.__main__ really wires to daemon.main. Standard library
only; runs in well under a second.
"""
import contextlib
import importlib
import io
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import daemon as dmod                 # noqa: E402


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


def run_main(argv):
    """call daemon.main(argv); return (exit_code_or_None, stdout, stderr)"""
    out, err = io.StringIO(), io.StringIO()
    code = None
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            dmod.main(argv)
    except SystemExit as e:
        code = e.code
    return code, out.getvalue(), err.getvalue()


def main():
    c = Checks()

    code, out, _ = run_main(["--version"])
    c("--version exits 0 and prints the version",
      code == 0 and dmod.__version__ in out, f"code={code} out={out!r}")

    code, out, _ = run_main(["--help"])
    c("--help exits 0 and shows the program name",
      code == 0 and "pomegranated" in out, f"code={code}")

    code, _, err = run_main(["--not-a-flag"])
    c("an unknown flag exits 2 with an error", code == 2 and err,
      f"code={code}")

    # valid args: build the Daemon with the parsed values, then serve. Stub
    # Daemon so the test binds nothing and does not block.
    seen = {}

    class FakeDaemon:
        def __init__(self, **kw):
            seen.update(kw)

        def serve(self):
            seen["served"] = True

    real = dmod.Daemon
    dmod.Daemon = FakeDaemon
    try:
        rc = dmod.main(["--sock", "/tmp/pom-x.sock",
                        "--state-dir", "/tmp/pom-sd", "--http-port", "9999"])
    finally:
        dmod.Daemon = real
    c("valid args build the Daemon with parsed values and serve",
      rc == 0 and seen.get("sock") == "/tmp/pom-x.sock"
      and seen.get("state_dir") == "/tmp/pom-sd"
      and seen.get("http_port") == 9999 and seen.get("served") is True,
      f"seen={seen}")

    # the defaults come from the role state dir and the socket path helper
    seen.clear()
    dmod.Daemon = FakeDaemon
    try:
        dmod.main([])
    finally:
        dmod.Daemon = real
    c("no args falls back to the default sock / state-dir / http-port",
      seen.get("served") is True and bool(seen.get("sock"))
      and bool(seen.get("state_dir")) and isinstance(seen.get("http_port"), int),
      f"seen={seen}")

    # __main__ delegates to daemon.main (importing it does not run the server,
    # because its sys.exit is guarded by __name__ == "__main__")
    m = importlib.import_module("pomegranate.__main__")
    c("pomegranate.__main__ wires to daemon.main",
      getattr(m, "main", None) is dmod.main)

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
