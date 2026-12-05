# Packaging and install

POMEGRANATE ships as a core service and two clients (see
[ARCHITECTURE.md](ARCHITECTURE.md)). On a Flipper One it is laid down by one
installer and run as a systemd service; during development everything also runs
straight from a checkout with the `bin/` shims ([CORE.md](CORE.md)). This note
covers the installed path.

## What goes where

`packaging/install.sh` lays down four things (all paths overridable):

| Thing | Default | What |
|---|---|---|
| The core package | `/opt/pomegranate/pomegranate` | the `pomegranate` Python package (stdlib only); `/opt/pomegranate` is the `PYTHONPATH` root |
| The panel app | `/opt/pomegranate/apps/panel.fap.py` | the FlipCTL panel, staged for the operator to add to FlipCTL (per-user) — see [PANEL.md](PANEL.md) |
| The launchers | `/usr/local/bin/pomegranated`, `/usr/local/bin/pomctl` | thin shims that run the installed package (the runtime `PYTHONPATH` is baked in) |
| The service | `/etc/systemd/system/pomegranate.service` | the systemd unit; its `ExecStart` is the installed `pomegranated` |

The service owns two directories, created and owned by systemd before the core
starts: `/run/pomegranate` (the API socket) and `/var/lib/pomegranate` (the
roles, the first-run token, and the engagements). The web UI is served by the
core itself over its management-interface HTTP transport ([WEBUI.md](WEBUI.md));
it needs nothing installed separately.

## Install

```
sudo packaging/install.sh
```

Idempotent — safe to re-run to upgrade in place. It copies the package and the
panel app, writes the launchers and the unit, creates the state directory, then
`systemctl daemon-reload` and `systemctl enable --now pomegranate.service`. The
core runs as **root**: it is the single owner of the interfaces, the nftables
zones and the radios, so it is deliberately not sandboxed away from the network
stack it exists to drive.

```
pomctl status                      # is the service up, and what version
systemctl status pomegranate       # systemd's view
systemctl restart pomegranate      # it is a managed service, not a one-shot
```

### Paths

Override by environment or flag: `--prefix` (`PREFIX`, the package root and
`PYTHONPATH`), `--bindir` (`BINDIR`), `--unitdir` (`UNITDIR`), and the state
directory (`STATEDIR`). `--no-systemd` installs the files without touching
systemd.

## First run

Once installed, go from a fresh device to a ready, scoped engagement in one step:

```
pomctl terms                               # read the authorization terms first
pomctl setup --name "Acme audit" --operator you --client Acme --authz SOW-7 \
             --accept \
             --allow ssid "Acme-*" --deny ssid "Acme-Guest"
```

`setup` shows the authorization terms, records the operator's **affirmation** of
them — operator, terms version, a SHA-256 of the terms, timestamped — to the
engagement log (`engagement.affirmed`) and the report cover, opens the
engagement, and seeds the scope. Without `--accept` it prints the terms and
changes nothing. The affirmation is evidence, not a second lock: transmitting
still turns on the authorization reference and a non-empty allow-scope (see
[ENGAGEMENT.md](ENGAGEMENT.md)). `pomctl affirm --operator you --accept` affirms
an engagement that was opened some other way.

## Uninstall

```
sudo packaging/install.sh --uninstall
```

Removes the package, the launchers and the unit, and stops/disables the
service. It **keeps** the engagement state under `/var/lib/pomegranate` — the
evidence trail is not something an uninstall should delete; remove it by hand if
you mean to.

## Staging (packaging and tests)

`DESTDIR` (or `--destdir`) lays the whole tree down under a staging root and
skips the systemd step, so it needs no root and touches nothing live:

```
DESTDIR=/tmp/stage packaging/install.sh
```

## Testing

- `python3 tests/install_unit.py` — host, no emulator, under a second: stages
  into a `DESTDIR` and checks the tree, the generated launchers and unit, that
  the staged package runs, a custom `BINDIR`, idempotency, and that uninstall
  keeps the state.
- `python3 tests/install_check.py` — boots a Flipper One in FlipperOneEmu, runs
  the installer for real, and proves the installed service starts, answers on
  the default socket, survives a restart, and uninstalls cleanly.

## Distribution (the FlipCTL app)

The on-device panel ([PANEL.md](PANEL.md)) is a FlipCTL app — a `panel.fap.py`
with a `# /// flipctl … # ///` manifest. FlipCTL installs apps from a
**catalogue**: an `apps.toml` index (the format FlipCTL's own catalogue uses,
`flipperdevices/flipctl-apps` — an array of `[[app]]` tables with name, path,
url, sha256, size and an optional runtime). There are two routes to a device:

1. **The official catalogue.** Submit the panel to `flipctl-apps` so the App
   Manager carries it. Whether Flipper's catalogue will list offensive security
   tooling is their call, hence —
2. **Our own channel.** `packaging/build-channel.py` assembles one into
   `dist/channel/`: the panel app, plus an `apps.toml` that points at it with its
   SHA-256 and size.

   ```
   packaging/build-channel.py --base-url https://your.host/pomegranate
   ```

   Host that directory anywhere. Then on the device either point the FlipCTL App
   Manager at the `apps.toml`, or fetch the app directly:

   ```
   fo_app.py fetch https://your.host/pomegranate/panel.fap.py \
             POMEGRANATE/panel.fap.py <sha256> <size>
   ```

   The Python Runtime the panel needs (`provides = "py"`) comes from FlipCTL's
   own catalogue; our channel carries only the app.

Tested: `tests/channel_unit.py` (host) builds a channel and checks the `apps.toml`
is valid FlipCTL format with the hash and size matching the app bytes;
`tests/channel_check.py` serves the channel and installs the panel from it on the
emulated device, verifying the integrity metadata (and that a tampered hash is
refused).

Installing from our channel **as a catalogue** is proven end to end on the
emulator (`tests/channel_catalogue_check.py`): pointed at our served `apps.toml`,
FlipCTL reads our catalogue, resolves the app beside it, pulls the Python Runtime
from its own catalogue, and installs the panel — the operator's `app install
NAME --catalogue URL|PATH`.

> **Pre-release note.** The Flipper One and FlipCTL are pre-release, so this
> follows FlipCTL's `apps.toml` as the emulator models it.
