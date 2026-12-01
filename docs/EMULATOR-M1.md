# M1: making the emulator carry POMEGRANATE

POMEGRANATE is developed against [FlipperOneEmu](https://github.com/KaraZajac/FlipperOneEmu).
This note breaks down the emulator work M1 needs. **The code lands in FlipperOneEmu** (BSD-3),
not here; this is the shared record of what and in what order.

## Where the emulator is today

FlipperOneEmu's MT7921 model (`qemu/hw/arm/flipper_one/mt7921.c`) models the chip as a
**station**. The "air" it hears — nearby access points (open / WPA2 / WPA3, on 2.4 and 5 GHz,
with real auth, association and 4-way handshakes) and, in monitor mode, a handful of client
devices at work — is simulated **in C, inside one QEMU instance** (`AIR_STAS = 5` hardcoded
clients). The device joins those APs; it does not run one. Two emulated Flippers cannot hear
each other, because each has its own private air.

That station model is well tested (the `--wifi` checks, the handshakes) and stays as it is.
M1 adds the new capability **alongside** it, opt-in, so none of that regresses.

## The shape: a shared Wi-Fi air over a socket

Follow the LoRa and cell precedent exactly. The LoRa module has an `air` chardev
(`qemu_chr_fe_write_all` to transmit, receive handlers to hear), and `scripts/lora_air.py` is
the medium: it connects to each device's `lora-air.sock`, relays every packet to the others
that are listening, and hosts simulated participants (the mesh bot and repeater). The Wi-Fi
air is the same idea for 802.11.

- **A `wifi-air` chardev** on the MT7921 model, wired by the launcher (`--wifi-air`, and a
  `mt7921.air=` global), opt-in. When it is set, the chip's transmit path also writes each
  802.11 frame to the socket, and frames read from the socket are injected into the chip's
  receive path as if heard on its current channel.
- **A simple framing** per frame: band, channel, rate/MCS, signal (RCPI/dBm), then the raw
  802.11 frame. (The receive path already builds an RXD of this shape; the transmit path
  already carries a TXD with the frame.)
- **`scripts/wifi_air.py`**, the medium: connects to one or more devices' `wifi-air.sock`
  (`-n NAME -n NAME2`, like `lora_air.py`), relays every frame to the other participants on
  the same channel, and hosts simulated client devices. Decodes frames for a readable log.

## Increments, in order

1. **The shared air socket. — Done** (FlipperOneEmu `83d8fde`, bring-up log 150). The
   `wifi-air` chardev on the MT7921 (opt-in, alongside the station model), newline-JSON
   framing, `run --wifi-air`, and `scripts/wifi_air.py` as the medium (a relay plus a test
   beacon). `scripts/wifi_air_check.py` verifies both directions on a running device: the
   medium's beacon is heard by a monitor on its channel, and a frame the chip transmits
   reaches the medium. PASS (105 s); `linux_check` unchanged.
2. **Reactive client devices in `wifi_air.py`. — Done** (FlipperOneEmu `3eaf8e9`, bring-up
   log 151). The medium's test beacon became an AP participant that answers probes and runs
   open-system authentication and association, and a few client participants that probe with
   randomised MACs and no network name (as phones do now), join the open test network under a
   stable identity MAC, carry a little traffic, scan in the background, and drop and
   re-handshake when deauthenticated — each naming what it is (Phone/Laptop/Tablet) in its WPS
   element, the shared-air equivalent of the in-C `air_stas[]`. `scripts/wifi_air_check.py`
   verifies, end to end on a running chip (the scan's `DROP_OTHER_UC` cleared as FlipCTL's
   monitor claim does, so unicast between other stations is heard), that the clients populate
   the air and that a deauthentication at one makes it handshake back in while the others keep
   their link. PASS (113 s); `linux_check` untouched (no C change, no QEMU rebuild). A WPA2
   join with a captured 4-way handshake can follow once the device itself is an AP (3).
3. **Device as an access point. — Done** (FlipperOneEmu `88f4823`, bring-up log 152). The
   mt76 / mac80211 AP path: a `BSS_INFO_UPDATE` with a `BCN_CONTENT` element offloads the
   beacon to the firmware (behind a TX descriptor), which the model keeps and puts on the
   shared air on the BSS's channel every 100 TU; a frame to the AP's BSSID is now received
   whether or not the chip is sniffing, and the host's answers go out on the AP's channel. So
   a host AP on the chip (`hostapd`, or `wpa_supplicant`'s AP mode — hostapd is not in the
   image, the driver path is the same) beacons the SSID into the air and takes clients; the
   association is the host's (`STA_REC_UPDATE` is only acknowledged). `scripts/wifi_ap_check.py`
   verifies it end to end: an open AP on the chip, and the medium's client joins through the
   host (`iw station dump`, `wpa_cli` `[ASSOC]`), its association request and the host's
   response on the air. PASS (89 s); `wifi_air_check` and `linux_check` unchanged.
4. **Injection / arbitrary transmit. — Done** (FlipperOneEmu `8e347a5` and earlier). The
   transmit path tees every 802.11 frame the chip sends onto the shared air (`wifi_tx`), so
   management frames injected from a monitor or AP interface — deauthentication above all — go
   into the air with nothing more. `wifi_air_check` (increment 2) already injects a deauth at a
   client from the monitor and watches it drop and handshake back in; `wifi_redblue_check`
   (increment 5) floods them. This is the hook the red deauth module and the rogue-AP responder
   need, and what the blue detectors watch for.
5. **Two Flippers, red against blue. — Done** (FlipperOneEmu `8e347a5`, bring-up log 153). With
   the air shared, one device's rogue AP and deauth flood and another's monitor-mode detection
   meet through the medium with nothing more — and it needed no new model code.
   `scripts/wifi_redblue_check.py`: two devices on `--wifi-air` (so neither has a synthetic air
   of its own), joined by one bare-relay medium; red injects from a monitor a rogue AP's beacons
   (POMEGRANATE-EVIL) and a broadcast deauthentication flood; blue, in monitor mode on channel
   6, flags both — the rogue beacon in its `bss`, ≥ 20 deauth frames from the spoofed BSSID.
   PASS (140 s). The headline: two emulated Flipper Ones, one attacking, one detecting, no
   hardware.

**M1 is done** — all five increments. The emulator carries POMEGRANATE: a populated, reactive
shared air, the device as an access point, frame injection, and two Flippers meeting on it red
against blue. The core service (M2) and the modules (M3 recon, M4 red, M5 blue) are built and
tested against it from here, no hardware needed.

## What this unblocks in POMEGRANATE

- Increment 1–2 → the **recon** module (M3) and the **blue detectors** (M5) can be built and
  tested against a populated air.
- Increment 3–4 → the **rogue AP**, **capture**, **portal**, **deauth** and **evil-twin**
  modules (M4).
- Increment 5 → the headline demo: two emulated Flipper Ones, one attacking, one detecting,
  no hardware.
