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

The live two-Flipper catch — one Flipper raising a rogue/evil-twin AP on a
shared airspace while another runs `apwatch` and alerts — is the next increment
(it rides on the emulator's shared-air support, which already carries AP beacons
between two Flippers). Deauth-flood and Karma/MANA detection, which need their
own frame-rate and probe-response counting rather than just the AP table, follow.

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

Run the device check on its own. Needs a Flipper OS build in the emulator (its
`scripts/fetch_os.py`). Standard library only.

## Next

- The **live two-Flipper red-against-blue catch**: one Flipper raises a
  rogue / evil-twin AP on the shared airspace, the other runs `apwatch` and
  alerts — the loop the project is built around, over the air end to end.
- **Deauth-flood detection**: count deauthentication / disassociation frames per
  BSS over a window and alert on a flood — the direct pair with the red `deauth`
  module.
- **Karma / MANA and Pineapple-like behaviour**: an access point answering many
  distinct directed probes, or probes for networks that do not exist.
- **Alerts on the device's screen** (with the UIs, M6): the alert history
  `apwatch` already keeps, surfaced on the panel.
