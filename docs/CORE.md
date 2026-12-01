# The core service

`pomegranated` is POMEGRANATE's core service: the single owner of the device's interfaces and
their roles, the engagement scope, the firewall zones and the API. Every other part — the
modules, the panel app, the web UI — is a client of it. See [ARCHITECTURE.md](ARCHITECTURE.md)
for the shape; this note tracks what is built, and how to run and test it against
[FlipperOneEmu](https://github.com/KaraZajac/FlipperOneEmu).

## The stack (M0)

Python, standard library only, for the core service and its client — the same toolchain the
emulator's own scripts use, so it runs on the device's Debian with no extra packages. Rust is
left open for a hot path (frame parsing) if one appears. The radio primitives stand on
Linux's own wireless stack and standard userspace tools (`hostapd` / MANA, `wpa_supplicant`,
`hcxdumptool`, `mdk4`) where that is the native path; POMEGRANATE's own code is the
orchestration, the scope and log, the detection logic and the UIs. Which primitives we
implement and which we drive is decided per module as the module lands.

## What is built

### Increment 1 — the service, its API, and the interface/role model

- **`pomegranated`** (`pomegranate/daemon.py`): the service, owning the interface/role model
  and answering one API.
- **The API** (`pomegranate/api.py`): newline-delimited JSON over a Unix socket at
  `/run/pomegranate/api.sock`. One request (an `op` and its arguments), one reply (`ok`, and
  an `error` on failure). The HTTP transport on the management interface, the event stream
  and the auth token come with later increments, carrying these same requests.
- **Interface discovery** (`pomegranate/interfaces.py`): reads `/sys/class/net` directly and
  classifies each interface — Wi-Fi, ethernet, wwan (the 5G modem), the USB gadget network,
  loopback — by the kernel's own signals (the wireless directory, `DEVTYPE`, the bound
  driver), not by name.
- **The role model** (`pomegranate/roles.py`): each interface is assigned one role —
  `uplink`, `management`, `audit`, `target`, `off` — persisted under
  `/var/lib/pomegranate/roles.json` so it survives a restart, and applied to the link (up for
  a working role, down for `off`). Loopback takes no role. The richer per-role setup — a
  default route and NAT for an uplink, the management firewall zone, monitor/AP mode for an
  audit radio, target isolation — lands on this same record in later increments.
- **`pomctl`** (`pomegranate/cli.py`): the first client — `status`, `interfaces`, `set-role`.

## Running it

From a checkout, without installing (the `bin/` shims set `PYTHONPATH`):

```
sudo bin/pomegranated &          # the service (root: it owns /run and the links)
bin/pomctl status
bin/pomctl interfaces
bin/pomctl set-role wlan0 audit
```

## Testing it against the emulator

`tests/core_check.py` boots a Flipper One in FlipperOneEmu, ships this package into the
guest, and drives it over the console: the service starts and its API answers, it discovers
and classifies the device's real interfaces, a role assignment applies and persists across a
restart, and the model fails closed on loopback and unknown roles.

```
# with the emulator checkout beside this repo, or $POMEGRANATE_EMU pointing at it
python3 tests/core_check.py
```

It needs a Flipper OS build fetched in the emulator (its `scripts/fetch_os.py`). Standard
library only; the device is torn down afterwards unless you pass `--keep`.

## Next

- Hold the engagement scope (allow/deny over SSID / BSSID / client / network / channel, deny
  wins, allow fails closed), checked at the core — see [ENGAGEMENT.md](ENGAGEMENT.md).
- The HTTP transport, bound to the management interface only, and the auth token that gates
  state-changing calls.
- Firewall zones per role (nftables): client and target zones can never reach management.
- Internet for rogue-AP clients through whichever uplink is up (wired preferred, 5G
  failover).
- The append-only engagement log — every action and capture, time- and (modem)
  position-stamped.
