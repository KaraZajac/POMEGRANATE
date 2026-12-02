# Recon

Recon is POMEGRANATE's first module (see the module model in
[ARCHITECTURE.md](ARCHITECTURE.md)): a monitor-mode survey of the air that
**feeds both sides** — the red modules choose targets from it, the blue
detectors reason over it — and becomes *the live picture every other module and
both UIs read from*. It transmits nothing. This note tracks what is built, and
how to run and test it against
[FlipperOneEmu](https://github.com/KaraZajac/FlipperOneEmu).

## What is built

### Increment 1 — the parser and the capture (the foundation)

A monitor interface hands up each frame with a radiotap header (the receiver's
metadata — signal, channel, PHY) in front of the 802.11 frame. Recon stands on
POMEGRANATE's **own** parser of those two formats, not on another tool.

- **The parser** (`pomegranate/dot11.py`): `parse(bytes)` returns a `Frame` — the
  kind of frame (beacon, probe request/response, auth/assoc, deauth, data, …),
  who sent it and to whom, and the **BSSID resolved from the to/from-DS flags**;
  and, for the management frames recon lives on, the **SSID**, the **channel**
  (from the DS element, or the HT operation element, or the radiotap frequency),
  the **security** an access point advertises (open / WEP / WPA / WPA2 / WPA3,
  reading the RSN and WPA elements — SAE reads as WPA3), and the **device name**
  a client leaks in its WPS or Wi-Fi-Direct element. It is pure and defensive:
  every field is bounds-checked and a short or malformed frame yields a `Frame`
  with `ok` false (a bad FCS too), because a monitor hears plenty of both.
- **The capture** (`pomegranate/sniff.py`): a packet socket (`AF_PACKET`) on a
  monitor interface, turned into a stream of parsed `Frame`s for a bounded time
  — the I/O layer the survey drives. The survey (increment 2) owns the radio and
  the channel hopping; this only reads.

The cross-band survey, the live picture (the access-point and station tables),
the channel hopping and the `recon` module lifecycle and API come in the next
increment; this increment is the eyes.

### Increment 2 — the module, the survey, and the live picture

Recon becomes a real module (the framework is `pomegranate/module.py`): a fixed
lifecycle, a declaration of what it is, and a live picture served over the API.
It is the pattern every later feature follows.

- **The module** (`pomegranate/recon.py`): `describe` / `configure` / `start` /
  `stop` / `status`. Its `describe` declares `side: both`, `interfaces:
  [audit]`, `transmits: false` — a passive survey. On `start` it finds the
  interface holding the `audit` role, puts its radio into monitor mode
  (`pomegranate/radio.py` — the one place that creates and tears down a monitor
  interface) and runs a background thread that **hops channels** across the
  sweep (the 2.4 GHz primaries and the common 5 GHz channels by default,
  configurable; a channel the radio will not tune is skipped). On `stop` it ends
  the thread and hands the radio back.
- **The live picture** (`recon.Picture`): every captured frame updates two
  tables — **access points** (BSSID, SSID, channel, band, security, signal,
  first/last seen, beacon count) and **stations** (a client's MAC, the SSIDs it
  probes, the BSSID it is associated with, the device name it leaks, signal,
  first/last seen). The table logic is pure (`Picture.update(frame)`), kept
  apart from the radio and the thread, so it is unit-tested without hardware.
  An access point's own frames and broadcast transmitters are never mistaken for
  stations.
- **The API** (`daemon.py`): `recon` returns the live picture and the survey's
  status; `modules` lists every module and what it declares; `module.start` /
  `module.stop` / `module.configure` drive one (state-changing, so token-gated
  over HTTP), and `module.status` reads it. The core stops a running module on a
  clean shutdown, so the radio is always handed back.
- **`pomctl`**: `modules`, `recon`, and `module start|stop|status|configure
  <name>` (`--channels`, `--dwell`).

6 GHz is in the band model and the parser; the default sweep leaves it out
(hardware- and regdomain-dependent) and it can be configured in. The `events`
stream — pushing picture updates and findings rather than polling `recon` —
comes with the UIs.

## Running it

Against a monitor interface the audit radio provides (here set up by hand, as the
recon module will do itself):

Through the core, once a Wi-Fi interface holds the `audit` role:

```
bin/pomctl set-role wlan0 audit
bin/pomctl modules                         # recon: both, needs audit, no transmit
bin/pomctl module start recon              # monitor mode + the channel-hopping survey
bin/pomctl recon                           # the live picture: access points and stations
bin/pomctl module configure recon --channels 1,6,11,36 --dwell 0.4   # (before start)
bin/pomctl module stop recon               # end the survey, hand the radio back
```

Or the capture alone, against a monitor interface set up by hand:

```
sudo iw phy phy0 interface add mon0 type monitor flags control otherbss
sudo ip link set mon0 up && sudo iw dev mon0 set channel 6
python3 -c 'from pomegranate import sniff; \
    [print(f.name, f.bssid, repr(f.ssid), f.channel, f.security, f.signal) \
     for f in sniff.capture("mon0", 3) if f.name == "beacon"]'
```

## Testing it

Fast host-side unit checks (no emulator, under a second):

```
python3 tests/dot11_unit.py     # the 802.11 / radiotap parser on synthetic frames
python3 tests/recon_unit.py     # the live-picture tables, and what the module declares
```

And end to end against the emulator — it boots a Flipper One with its synthetic
air (`run --wifi`, which beacons four networks across 2.4 and 5 GHz), puts the
MT7921 into monitor mode, and reads them with POMEGRANATE's own capture and
parser:

```
python3 tests/sniff_check.py    # capture + parse on the air: APs, channels, security
python3 tests/recon_check.py    # the module end to end: start, survey both bands, stop
```

Run the device checks one at a time. Needs a Flipper OS build in the emulator
(its `scripts/fetch_os.py`). Standard library only.

## Next

- The `events` stream: push picture updates and findings to the UIs, instead of
  polling `recon`.
- Aging: expire an access point or station not seen for a while, and keep a
  signal history, so the picture reflects now.
- Feeding the modules: red (M4) chooses targets from the picture — through the
  core's scope — and blue (M5) reasons over it (duplicate SSID/BSSID, signal and
  fingerprint anomalies, deauth floods, Karma/MANA responders).
