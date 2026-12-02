# Red modules

The red modules are the offensive features — a rogue access point, handshake and
PMKID capture, a captive/evil portal, deauthentication, an enterprise evil twin,
a WPA3 downgrade test. Each is a module (the framework in
[module.py](../pomegranate/module.py); see [RECON.md](RECON.md) for the first
one), and each that puts energy on the air is **scope-gated at the core**. This
note tracks what is built, and how to run and test it against
[FlipperOneEmu](https://github.com/KaraZajac/FlipperOneEmu).

## The transmit gate

A transmitting module never chooses its own targets. Before it touches the air
it asks the core — `Daemon.authorize_transmit(kind, value)` — and the core
refuses unless **an engagement is open, it may transmit** (an authorization
reference, a non-empty allow-scope, not past its end — all fail-closed, see
[ENGAGEMENT.md](ENGAGEMENT.md)) **and the target is in scope**. The grant is
written to the engagement log. This is the one chokepoint from
[ARCHITECTURE.md](ARCHITECTURE.md): a bug in a module cannot put a transmission
out of scope, because the decision is not the module's to make. The gate is
checked before any radio work, so a refused action never reaches the air.

## What is built

### Increment 1 — the rogue access point

- **The module** (`pomegranate/rogueap.py`): `side: red`, needs an `audit`
  radio, `transmits: true`. `configure` takes the `ssid`, `channel` and
  `security` (open or WPA2 with a PSK); `start` raises the access point and
  `stop` ends it. On `start` it passes the SSID through the core's transmit gate
  first, then raises the AP on the audit radio — so a client associates and a
  man-in-the-middle flow runs behind it (the firewall's `CLIENTS` zone and the
  uplink NAT carry the clients out). It answers broadcast probes as any AP does;
  directed-probe (Karma/MANA) answering for arbitrary names is a later
  refinement and de-prioritised — modern clients probe with no name and random
  MACs (the threat note in the README).
- **AP mode** (`pomegranate/radio.py`): the native path is `wpa_supplicant`'s AP
  mode (`mode=2`); hostapd is not in the image. The control socket stops it
  (`wpa_cli … terminate`), never a broad process kill. `status` lists the
  associated stations (`iw … station dump`).
- **The core** (`daemon.py`): `authorize_transmit` (the gate, which logs the
  grant) and `log_event` (the module's start/stop in the engagement log). The
  rogue AP is driven through the module API (`module start|stop|status|configure
  rogue-ap`), and stopped on a clean shutdown so the radio is handed back.

Recon and the rogue AP both want the audit radio (one in monitor mode, one in AP
mode); run one at a time for now — an arbitration so they share or hand off is a
later increment.

## Running it

```
bin/pomctl set-role wlan0 audit
bin/pomctl engagement-open --name "Acme audit" --operator you --client Acme --authz SOW-7
bin/pomctl scope-add allow ssid "Acme-Guest"       # the SSID the rogue AP will raise
bin/pomctl module configure rogue-ap --ssid Acme-Guest --channel 6
bin/pomctl module start rogue-ap                   # refused unless in scope + may transmit
bin/pomctl module status rogue-ap                  # the SSID, and the clients that joined
bin/pomctl module stop rogue-ap
```

## Testing it

Fast host-side unit checks (no emulator, under a second):

```
python3 tests/rogueap_unit.py   # what it declares, configure validation, the transmit gate
```

And end to end against the emulator — it boots a Flipper One with the shared air
and a medium carrying one client, raises the rogue AP, and watches the client
join (and an out-of-scope SSID be refused on the device):

```
python3 tests/rogueap_check.py  # the rogue AP: AP mode, a client joins, scope-gated, logged
```

Run the device checks one at a time. Needs a Flipper OS build in the emulator
(its `scripts/fetch_os.py`). Standard library only.

## Next

- Capture: the 4-way handshake and PMKID off the audit radio (and off a client a
  deauth knocks loose), to crackable formats for off-device cracking.
- Captive / evil portal: DNS and a web server behind the rogue AP, with the
  internet path the uplink already provides.
- Deauthentication: scope-gated and logged, to move clients onto the rogue AP.
- Enterprise evil twin (802.1X/EAP) and the WPA3 transition-mode downgrade test.
