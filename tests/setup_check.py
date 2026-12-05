#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Checks first-run setup on a running Flipper One.

    tests/setup_check.py [--keep]

Boots FlipperOneEmu, ships the package, starts the core, and drives `pomctl`
over the socket the way an operator would at first run:
 - `pomctl terms` shows the authorization terms (an open op);
 - `pomctl setup` without --accept returns the terms and opens nothing;
 - `pomctl setup --accept ...` opens a scoped engagement, records the
   affirmation, and reports it may transmit;
 - `pomctl engagement` reads the affirmation back, and the engagement log
   records `engagement.affirmed`.

Needs a Flipper OS build in the emulator (scripts/fetch_os.py). Standard
library only; one guest, torn down afterwards unless you pass --keep.
"""
import argparse
import os
import pathlib
import shutil
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import emu                                           # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep", action="store_true", help="keep the device afterwards")
    args = ap.parse_args()
    if not emu.have_os():
        sys.exit("no Flipper OS build: run scripts/fetch_os.py in the emulator")

    check = emu.st.Checks()
    t0 = time.time()
    name = f"pomsetup-{os.getpid()}"
    d, con = emu.boot(name, flags=())
    try:
        emu.ship(con)
        s0 = emu.start_daemon(con)
        check("the core starts and its API answers",
              bool(s0 and s0.get("ok")), f"status={s0} log={emu.daemon_log(con)}")

        # 1. the terms are readable (an open op)
        t = emu.pomctl(con, "terms")
        check("pomctl terms shows the authorization terms",
              t.get("ok") and bool(t.get("terms")) and t.get("terms_version"),
              f"terms={t}")

        # 2. setup without --accept returns the terms and opens nothing
        na = emu.pomctl(con, "setup --name NoAccept --authz SOW-0")
        active_before = emu.pomctl(con, "engagement").get("engagement")
        check("setup without --accept returns the terms and opens nothing",
              na.get("accept_required") is True and active_before is None,
              f"na={na} active={active_before}")

        # 3. setup --accept opens a scoped engagement and affirms
        su = emu.pomctl(con, "setup --name E2E --operator kara --client ACME "
                             "--authz SOW-9 --accept --allow ssid Acme-* "
                             "--deny ssid Acme-Guest")
        e = su.get("engagement", {})
        check("setup --accept opens the scoped engagement and may transmit",
              su.get("ok") and e.get("name") == "E2E"
              and e.get("scope", {}).get("allow", {}).get("ssid") == ["Acme-*"]
              and su.get("can_transmit") is True,
              f"setup={su}")
        check("the affirmation is recorded on the engagement",
              (e.get("affirmation") or {}).get("operator") == "kara"
              and e["affirmation"].get("terms_version"),
              f"aff={e.get('affirmation')}")

        # 4. the affirmation reads back, and the log records it
        rd = emu.pomctl(con, "engagement").get("engagement", {})
        log = emu.pomctl(con, "log").get("log", [])
        check("engagement read-back and the log carry the affirmation",
              (rd.get("affirmation") or {}).get("operator") == "kara"
              and any(x.get("event") == "engagement.affirmed" for x in log),
              f"read_aff={rd.get('affirmation')} "
              f"events={[x.get('event') for x in log]}")

        dt = int(time.time() - t0)
        print(f"{'PASS' if not check.failed else 'FAIL'}: {check.failed} failed, "
              f"5 checks, {dt}s")
        return 1 if check.failed else 0
    finally:
        emu.stop(name)
        if not args.keep and d.is_dir() and d.name.startswith("pomsetup-"):
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
