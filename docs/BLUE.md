# Blue modules

The blue modules are the defensive features — detecting, in the air around you,
the very attacks the red side runs: rogue and evil-twin access points, deauth
floods, Karma/MANA responders, Pineapple-like behaviour. Each is a module (the
framework in [module.py](../pomegranate/module.py), as recon and the red modules
are; see [RECON.md](RECON.md) and [RED.md](RED.md)), and each **reasons over the
same recon survey** the red side chooses targets from. This note tracks what is
built, and how to run and test it against
[FlipperOneEmu](https://github.com/KaraZajac/FlipperOneEmu).

## The recon picture

A blue module is the mirror image of a transmitting red one. It **owns no radio
and puts nothing on the air** (`transmits: false`, `interfaces: ()`): it reads
recon's live picture through the core — `Daemon.recon_picture()`, the same
access-point and station tables a UI reads — and runs its heuristics over it.
One monitor survey (recon) feeds both sides at once, which is the point of
[ARCHITECTURE.md](ARCHITECTURE.md)'s single picture: red picks targets from it,
blue finds threats in it, and the two never contend for the radio.

A detector raises **findings** (its current read of the picture) and logs each
newly-seen one into the engagement as an **alert** (`log_event`, recorded only
while an engagement is open — the same gate the red modules' actions pass
through). It transmits nothing, so there is no scope gate to clear; detection is
always allowed.

## What is built

### Increment 1 — the evil-twin / rogue-AP detector

The blue counterpart to the red rogue access point. A legitimate network is
internally consistent — every access point in an ESS advertises the same SSID
with the **same security**. So the strongest, lowest-false-positive signal of a
rogue is a single SSID advertised by more than one BSSID with *different*
security: an **OPEN twin** of a secured network, or a **WPA2 twin of a WPA3**
one (the lure behind the downgrade test in [RED.md](RED.md)). The detector finds
exactly that, and stays quiet on genuine networks.

- **The heuristics** (`pomegranate/apdetect.py`, pure): `analyze(aps)` takes
  recon's access-point records and returns findings, most-severe first:
  - **open-twin** (high) — one SSID advertised both secured and OPEN; the open
    twin lures clients onto an unprotected AP.
  - **evil-twin** (high) — one SSID advertised with mismatched security suites
    across BSSIDs (e.g. WPA2 beside WPA3-SAE); a downgrade / evil-twin lure.
  - **duplicate-ssid** (low / info) — one SSID, several BSSIDs, *consistent*
    security; a multi-AP network, or a twin hiding in one. Context, not an alarm
    (raised to `low` only when the BSSIDs span more than one vendor OUI).

  A hidden (empty) SSID cannot be twinned by name, so it is not grouped. The
  locally-administered MAC bit and the OUI are exposed (`mac_is_laa`, `oui`) and
  carried as finding attributes, but are **not alarms on their own** — software
  APs and the emulator all beacon from `02:` locally-administered MACs, so the
  bit alone would cry wolf on every genuine AP in the air. Being pure, the whole
  thing is unit-tested without a radio.

- **The module** (`pomegranate/apwatch.py`): `side: blue`, needs **no
  interface**, `transmits: false`. `start` begins a watcher that reads recon's
  picture every couple of seconds (`configure --interval`), runs `analyze`, and
  logs each newly-seen finding once (de-duplicated) as an `apwatch.alert`.
  `status` reports whether it is watching, the sweeps done, the APs seen and the
  worst severity standing; the read-only `apwatch` API (`pomctl apwatch`) returns
  the current findings and the alert history. `stop` ends the watcher. It refuses
  to start if recon is not available to watch.

Deauth-flood and Karma/MANA detection, which need their own frame-rate and
probe-response counting rather than just the AP table, follow.

### Increment 2 — the live two-Flipper catch (red against blue)

The loop the project is built around, now closed over the air. Two emulated
Flipper Ones share one airspace (FlipperOneEmu's `run --wifi-air` and its
`scripts/wifi_air.py` medium): the medium beacons a legitimate secured network,
**CorpNet** (WPA2), as the ambient environment. **Red**, on one Flipper, raises
an **OPEN** rogue access point with the same SSID (the `rogue-ap` module,
scope-gated at the core). **Blue**, on the other, runs `recon` and `apwatch` and
catches it: recon hears both CorpNets over the air — the medium's WPA2 one and
red's OPEN twin, two BSSIDs with mismatched security — and `apwatch` raises one
high `open-twin` finding and logs an `apwatch.alert` into blue's engagement.
Nothing passes between the two Flippers but the air.

The one piece this needed was emulator-side. The shared-air medium could beacon
only an open network, so it gained a `--beacon-security wpa2` option (the privacy
bit and an RSN element, for the air picture — it does not run the 4-way
handshake), so a legitimate *secured* network can stand on the air for an
attacker to twin. That lands in FlipperOneEmu (`scripts/wifi_air.py`); everything
else is POMEGRANATE's existing `rogue-ap`, `recon` and `apwatch`, unchanged — one
survey, read from both ends.

## Running it

```
bin/pomctl set-role wlan0 audit
bin/pomctl module start recon                      # the survey the detector reads
bin/pomctl module start apwatch                    # watch the picture for twins / rogues
bin/pomctl apwatch                                 # the findings, worst first, and the alerts
bin/pomctl module configure apwatch --interval 5   # (before start) seconds between sweeps
bin/pomctl module stop apwatch
```

With an engagement open, each newly-seen finding is written to the log as an
`apwatch.alert` (severity, SSID, the BSSIDs, and why).

## Testing it

Fast host-side unit checks (no emulator, under a second):

```
python3 tests/apwatch_unit.py   # the heuristics (no false positive on the real air;
                                # open-twin / evil-twin / duplicate), and the sweep/alert logic
```

And end to end against the emulator — it boots a Flipper One with the synthetic
air (four genuine, distinctly-named networks), surveys it with recon, and
watches the detector stay quiet (no false positives), then flags a crafted OPEN
twin of a real network on the device:

```
python3 tests/apwatch_check.py  # apwatch: listed (blue, no radio), no false positive on the real air, an open twin flagged
```

And the flagship red/blue loop, end to end over the air — two Flipper Ones, red
raising an OPEN twin of a secured network while blue catches it:

```
python3 tests/redblue_unit.py   # the medium's secured beacon + the catch, on the host (no boot)
python3 tests/redblue_check.py  # two Flippers on one air: red's open twin caught by blue's apwatch
```

Run each device check on its own. Needs a Flipper OS build in the emulator (its
`scripts/fetch_os.py`). Standard library only.

## Next

- **Deauth-flood detection**: count deauthentication / disassociation frames per
  BSS over a window and alert on a flood — the direct pair with the red `deauth`
  module.
- **Karma / MANA and Pineapple-like behaviour**: an access point answering many
  distinct directed probes, or probes for networks that do not exist.
- **Alerts on the device's screen** (with the UIs, M6): the alert history
  `apwatch` already keeps, surfaced on the panel.
