#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host checks for drop-in module plugins (no emulator).

    tests/plugins_unit.py

A plugin is a .py file in <state_dir>/plugins/ that registers a Module. The core
imports them at startup (plugins.load) before building the modules, so a plugin
starts and stops like a built-in. These checks cover discovery, loading (a good
plugin registers and builds; a broken import is recorded, not fatal; a module
that registers but fails to instantiate is skipped), and the open `plugins` op.
Standard library only; well under a second.
"""
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import daemon as dmod               # noqa: E402
from pomegranate import module as module_mod         # noqa: E402
from pomegranate import plugins                       # noqa: E402

GOOD = (
    "from pomegranate.module import Module, register\n"
    "@register\n"
    "class GoodPlug(Module):\n"
    "    NAME = 'test-good-plugin'\n"
    "    SIDE = 'both'\n"
    "    def status(self):\n"
    "        return {'plugin': True}\n")
BAD_IMPORT = "import totally_not_a_real_module_zzz_qwerty\n"
BAD_INIT = (
    "from pomegranate.module import Module, register\n"
    "@register\n"
    "class BadInit(Module):\n"
    "    NAME = 'test-badinit-plugin'\n"
    "    def __init__(self, core):\n"
    "        raise RuntimeError('boom in init')\n")

TEST_NAMES = ["test-good-plugin", "test-badinit-plugin"]


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


def main():
    c = Checks()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            pdir = pathlib.Path(tmp) / "plugins"
            pdir.mkdir()
            (pdir / "good.py").write_text(GOOD)
            (pdir / "bad_import.py").write_text(BAD_IMPORT)
            (pdir / "bad_init.py").write_text(BAD_INIT)
            (pdir / "_skip.py").write_text("raise Exception('never loaded')\n")

            # 1. discovery: .py, not _-prefixed, sorted
            c("discover finds the .py plugins and skips _-prefixed files",
              [p.name for p in plugins.discover(tmp)]
              == ["bad_import.py", "bad_init.py", "good.py"],
              f"found={[p.name for p in plugins.discover(tmp)]}")

            # 2. load: good registers; bad import is an error, not fatal
            rep = plugins.load(tmp)
            loaded = {p["file"] for p in rep["loaded"]}
            errs = {e["file"] for e in rep["errors"]}
            c("load registers the good plugin and reports it",
              "good.py" in loaded
              and "test-good-plugin" in module_mod.REGISTRY
              and any("test-good-plugin" in p["registered"]
                      for p in rep["loaded"]), f"rep={rep}")
            c("a plugin that cannot import is recorded as an error, not fatal",
              "bad_import.py" in errs and "good.py" not in errs,
              f"errs={rep['errors']}")

            # 3. the daemon loads plugins at startup, builds the good one, skips
            #    the bad-init one, and exposes it all alongside the built-ins
            d = dmod.Daemon(sock=str(pathlib.Path(tmp) / "s.sock"),
                            state_dir=tmp)
            c("the daemon builds the good plugin and skips the bad-init one",
              "test-good-plugin" in d._modules
              and "test-badinit-plugin" not in d._modules,
              f"mods={sorted(d._modules)[:3]}...")
            pl = d.handle({"op": "plugins"}, authenticated=False)
            c("plugins is an open op listing the loaded drop-ins and the errors",
              pl["ok"] and any(x["file"] == "good.py" for x in pl["loaded"])
              and any(e["file"] == "bad_import.py" for e in pl["errors"])
              and pl["dir"].endswith("plugins"), f"pl={pl}")
            names = {m["name"] for m in
                     d.handle({"op": "modules"}, authenticated=False)["modules"]}
            c("the drop-in module appears in modules with the built-ins, and is "
              "startable like one",
              "test-good-plugin" in names and "recon" in names,
              f"names has plugin={'test-good-plugin' in names}")

            # 4. an empty / absent plugins dir is fine
            empty = plugins.load(str(pathlib.Path(tmp) / "nope"))
            c("a missing plugins dir loads nothing, no error",
              empty["loaded"] == [] and empty["errors"] == [])
    finally:
        for n in TEST_NAMES:
            module_mod.REGISTRY.pop(n, None)          # don't pollute the registry

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
