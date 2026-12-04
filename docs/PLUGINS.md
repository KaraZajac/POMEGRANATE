# Plugins: drop-in modules

POMEGRANATE's features are Modules behind the core ([ARCHITECTURE.md](ARCHITECTURE.md)).
A **plugin** is just one more — a `.py` file you drop in the plugins directory that
defines a `Module` subclass and registers it. The core imports every plugin at
startup, **before** it builds the modules, so your module appears in `modules` and
starts and stops exactly like a built-in. This is the extension point Hak5's module
repository gives, without a store.

## Where

`<state-dir>/plugins/` — by default `/var/lib/pomegranate/plugins/`. Every `*.py`
not starting with `_` is loaded. `bin/pomctl plugins` lists what loaded (and the
module names each file registered) and any errors.

## Writing one

A plugin is a `Module` — the same lifecycle the built-ins use ([RECON.md](RECON.md)):

```python
from pomegranate.module import Module, register

@register
class Beacon(Module):
    NAME = "beacon"
    SIDE = "blue"              # red | blue | both
    INTERFACES = ("audit",)   # the roles it needs
    TRANSMITS = False         # does it put energy on the air?

    def status(self):
        return {"running": self.running()}
    # describe / configure / start / stop / status, as the built-ins do
```

Drop it in the plugins directory and (re)start the core; `pomctl modules` shows
`beacon`, and `pomctl module start beacon` runs it through the **same scope and
transmit gates** as any built-in — a plugin cannot widen its own scope.

## Trust

A plugin is **arbitrary Python the core imports and runs as itself** (root, on the
device). The plugins directory is operator-controlled, like installing a package —
**put there only modules you trust and have read.** A plugin that fails to import
is skipped and its error recorded (`pomctl plugins`); one that registers but cannot
instantiate is skipped by `module.build`. Neither crashes the core.

## Testing

```
python3 tests/plugins_unit.py   # discovery; loading a good / broken-import /
                                # bad-init plugin; and the open `plugins` op,
                                # against a temporary plugins directory
```
