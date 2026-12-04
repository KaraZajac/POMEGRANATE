# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Drop-in modules: load operator-provided Module subclasses at startup.

POMEGRANATE's features are Modules behind the core (``module.py``). A plugin is
just one more: a ``.py`` file in the plugins directory that defines a ``Module``
subclass and registers it with ``@register``. The core imports every plugin
*before* it builds the modules, so a plugin appears in ``modules`` and starts and
stops exactly like a built-in — the extension point the WiFi Pineapple's module
repo gives, without a store.

**Trust model.** A plugin is arbitrary Python the core imports and runs as itself
(root, on the device). The plugins directory is operator-controlled, like
installing a package — put there only modules you trust. A plugin that fails to
import is **skipped**, its error recorded, and the core still comes up; so is a
module that registers but cannot instantiate (``module.build`` isolates that).
"""
import importlib.util
import pathlib
import sys


def plugin_dir(state_dir):
    return pathlib.Path(state_dir) / "plugins"


def discover(state_dir):
    """the plugin files present — ``*.py`` not starting with ``_`` — sorted"""
    d = plugin_dir(state_dir)
    if not d.is_dir():
        return []
    return sorted(p for p in d.glob("*.py") if not p.name.startswith("_"))


def load(state_dir):
    """import every plugin so it registers; return {dir, loaded, errors}.

    Importing a plugin runs its ``@register``, adding its Module to
    ``module.REGISTRY``; a later ``module.build()`` then instantiates it. @loaded
    lists ``{file, registered}`` (the module NAMEs each file added); @errors lists
    ``{file, error}`` for files that would not import.
    """
    from . import module as module_mod
    loaded, errors = [], []
    for path in discover(state_dir):
        modname = f"pomegranate_plugin_{path.stem}"
        before = set(module_mod.REGISTRY)
        try:
            spec = importlib.util.spec_from_file_location(modname, path)
            mod = importlib.util.module_from_spec(spec)
            sys.modules[modname] = mod
            spec.loader.exec_module(mod)
        except Exception as ex:
            sys.modules.pop(modname, None)
            errors.append({"file": path.name,
                           "error": f"{type(ex).__name__}: {ex}"})
            continue
        loaded.append({"file": path.name,
                       "registered": sorted(set(module_mod.REGISTRY) - before)})
    return {"dir": str(plugin_dir(state_dir)), "loaded": loaded,
            "errors": errors}
