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

## Running it

Against a monitor interface the audit radio provides (here set up by hand, as the
recon module will do itself):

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
```

And end to end against the emulator — it boots a Flipper One with its synthetic
air (`run --wifi`, which beacons four networks across 2.4 and 5 GHz), puts the
MT7921 into monitor mode, and reads them with POMEGRANATE's own capture and
parser:

```
python3 tests/sniff_check.py    # capture + parse on the air: APs, channels, security
```

Run the device checks one at a time. Needs a Flipper OS build in the emulator
(its `scripts/fetch_os.py`). Standard library only.

## Next

- The survey: the recon **module** (`describe` / `configure` / `start` / `stop` /
  `status`) owns the audit radio in monitor mode and **hops channels** across 2.4
  / 5 / 6 GHz.
- The live picture: an access-point table (BSSID, SSID, channel, band, security,
  signal, first/last seen, beacon count) and a station table (clients, the SSIDs
  they probe, the BSSID they associate with, device name), exposed over the API
  as `recon` and streamed on `events` — what the UIs and every other module read.
