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

### Increment 2 — the engagement and its scope (the fail-closed core)

Everything POMEGRANATE does happens inside a named, scoped, logged **engagement**, and one
chokepoint — not each module — decides what may be touched. This is the core's central
correctness property (see [ENGAGEMENT.md](ENGAGEMENT.md)).

- **The scope** (`pomegranate/scope.py`): allow and deny lists over `ssid` (exact or an
  fnmatch pattern), `bssid` and `client` (a full MAC or an OUI prefix), `net` (a CIDR or a
  VLAN) and `channel` (a number or a band). The decision is **deny-wins** and **fail-closed**:
  an empty allow-list is in scope of nothing, so a fresh engagement can touch nothing until
  the operator says what it may.
- **The engagement** (`pomegranate/engagement.py`): an identity (name, operator, client, an
  authorization reference, a start and an optional end time), its scope, and a store for the
  one active engagement under `<state>/engagements/<id>/`. `can_transmit()` is the gate a
  transmitting module must pass — no authorization reference, an empty allow-scope, or a
  passed end time each fails closed.
- **The log** (`pomegranate/engagementlog.py`): append-only, one JSON object per line, each
  stamped with a wall-clock and a monotonic time, and a device position (a live GNSS fix read
  off a serial NMEA source, or a manual site fix set with `set-location`). The engagement opening and close and
  every scope edit are recorded now; module
  actions and captures join them as those land. It is the evidence trail the report is built
  from.
- **`pomctl`**: `engagement-open` / `engagement` / `engagement-close`, `scope` /
  `scope-add` / `scope-rm` / `scope-check`, `log`, `report` (the Markdown client
  report, from the open `engagement.report` op), `deliver` (POST that report to a
  collector URL), `location` / `set-location` (the device position that geotags
  the log), `wigle` (the recon survey as WiGLE CSV), `pool` (the probe/SSID pool —
  networks clients want), `ble` (BLE / Bluetooth recon), `campaigns` /
  `campaign-start` / `campaign-stop` (templated automated runs), `plugins`
  (the drop-in modules loaded at startup; see [PLUGINS.md](PLUGINS.md)), and the
  payload commands `payloads` / `payload-run` / `payload-stop` (on-device
  automation scripts; see [PAYLOADS.md](PAYLOADS.md)), and the fleet commands
  `c2` / `c2-enroll` / `c2-unenroll` (check in to a self-hosted C2; see
  [FLEET.md](FLEET.md)).

### Increment 3 — the second transport and the token

The one API now answers over two transports, with a token that gates every
state-changing call. The invariant is that both transports carry the *same*
requests through one dispatch, so the socket, the web UI and a remote tool are
the same API.

- **The HTTP transport** (`pomegranate/daemon.py`): a `POST /api` carrying the
  same JSON request as the socket (plus `GET /health`). The core binds it to the
  **management interface's addresses only** — not `0.0.0.0` — so it is
  unreachable from a client or target network whatever else is misconfigured,
  which is the architecture's standing guarantee. The listener moves when the
  management role moves, with no restart.
- **The token** (`pomegranate/api.py`, `daemon.py`): minted once at first run and
  persisted `0600` under `<state>/token`. A state-changing call over HTTP must
  carry it as `Authorization: Bearer <token>`; read-only calls need not. The gate
  is **fail-closed**: only a listed read-only op is open, so a new op is closed to
  unauthenticated callers until it is explicitly opened. The Unix socket is
  trusted by its own `0660` permissions, so local tools need no token; a remote
  caller reads the token once over the socket (`pomctl token`) to be authorized.
- **`HTTPClient`** (`pomegranate/api.py`) and **`pomctl --http HOST[:PORT]
  [--token …]`**: the same client, over HTTP.

### Increment 4 — the firewall zones

The core puts each interface in an nftables zone by its role and enforces the
zone policy, as defence in depth behind the management-only binding.

- **The zones** (`pomegranate/firewall.py`): `management → MGMT`,
  `uplink → UPLINK`, `audit → CLIENTS` (a rogue AP's clients attach to the audit
  radio), `target → TARGET`. The policy is **default-drop** on input and forward,
  drops logged: a rogue-AP client reaches the internet through an uplink
  (`CLIENTS → UPLINK`, accepted and NATed — the MITM path), while management is
  never reachable from a client or target zone (`CLIENTS/TARGET → MGMT` dropped).
  The generated ruleset replaces itself atomically, so re-applying on a role
  change never stacks duplicate rules, and no rule is emitted for an empty zone.
- **Owned by the core** (`daemon.py`): the firewall is (re)built at startup and
  whenever a role changes, flushed on a clean stop, and reported by `status` and
  the `firewall` op. Without `nft` in the image the core reports the firewall
  unavailable and keeps running — the binding still holds.
- **`pomctl firewall`** (and `--ruleset` for the nftables script).

With the management-only binding from increment 3, the isolation now holds two
independent ways: the API binds to management addresses only, *and* the firewall
drops the path from a client or target network.

### Increment 5 — the uplink path

A rogue AP's clients reach the internet through an uplink, so a man-in-the-middle
flow has a real path out. The firewall already accepts and masquerades
`CLIENTS -> UPLINK` (increment 4); this increment adds the routing half the core
owns.

- **The uplink** (`pomegranate/uplink.py`): the core turns on IP forwarding while
  a live uplink exists, and gives each uplink's default route a **metric** by
  preference — a wired port before the 5G modem before a Wi-Fi uplink (the role
  table in ARCHITECTURE.md) — so the preferred, live uplink carries the traffic.
  Failover is then the kernel's own: a route on a down link is not used, and the
  next uplink's (higher-metric) route takes over at once, with no daemon in the
  loop. Acquiring an uplink's address and gateway — DHCP on a wired port, the
  modem's own connection for 5G — is the layer above this one; the core
  arbitrates over whatever default routes those put in place.
- **Owned by the core** (`daemon.py`): the uplink is rebuilt at startup and on
  every role change; the live picture — which uplink carries traffic now — is
  recomputed on demand, so a carrier drop is reflected at once, even between
  rebuilds. `ip_forward` is saved on first use and restored on a clean stop.
  Reported by `status` and a read-only `uplink` op; without `ip` the core reports
  the uplink unavailable and carries on.
- **`pomctl uplink`**: the uplinks, their preference and metric, which one is
  active, and the interface the kernel egresses now.

IPv4 for now, to match the firewall's one table. A netlink watch that re-applies
the metrics when an uplink appears or leaves mid-run — rather than on the next
role change — is a later refinement; the kernel already fails the data path over
on its own.

## Running it

From a checkout, without installing (the `bin/` shims set `PYTHONPATH`):

```
sudo bin/pomegranated &          # the service (root: it owns /run and the links)
bin/pomctl status
bin/pomctl interfaces
bin/pomctl set-role wlan0 audit
bin/pomctl firewall                        # the zones, and whether nft applied them
bin/pomctl uplink                          # the uplinks, their preference, and routing
bin/pomctl terms                           # the authorization terms to affirm
bin/pomctl setup --name "Acme audit" --operator you --client Acme --authz SOW-7 \
                 --accept --allow ssid "Acme-*"   # first run: affirm, open, scope in one
# or step by step:
bin/pomctl engagement-open --name "Acme audit" --operator you --client Acme --authz SOW-7
bin/pomctl scope-add allow ssid "Acme-*"
bin/pomctl scope-check ssid Acme-Guest     # IN SCOPE: allowed by ssid rule 'Acme-*'
bin/pomctl engagement                      # identity, scope, and whether it may transmit

# over HTTP, from the web UI or a remote tool (management interface only)
bin/pomctl token                           # read the token once, over the socket
bin/pomctl --http 10.0.0.1 status          # a read-only call needs no token
bin/pomctl --http 10.0.0.1 --token "$TOK" scope-add allow ssid "Acme-*"
```

## Testing it

Fast host-side unit checks (no emulator, under a second each):

```
python3 tests/scope_unit.py     # the scope and engagement logic
python3 tests/http_unit.py      # the token, the auth gate, an HTTP round-trip
python3 tests/firewall_unit.py  # the role -> zone mapping and the nft ruleset
python3 tests/uplink_unit.py    # the uplink ranking, route metrics, forwarding switch
```

And end to end against the emulator — each boots a Flipper One in FlipperOneEmu, ships this
package into the guest, and drives it over the console:

```
# with the emulator checkout beside this repo, or $POMEGRANATE_EMU pointing at it
python3 tests/core_check.py     # the service, the API, interface discovery, the role model
python3 tests/scope_check.py    # the engagement, the scope decisions, the log, persistence
python3 tests/http_check.py     # the HTTP transport bound to management, the token gate
python3 tests/firewall_check.py # the nftables zones: default-drop, NAT path, isolation
python3 tests/uplink_check.py   # the uplink path: preference, metrics, forwarding, failover
```

Run the device checks one at a time: each boots its own Flipper One, and
`http_check` in particular assigns an address and waits for the listener, so it
is sensitive to a host running several guests at once.

They need a Flipper OS build fetched in the emulator (its `scripts/fetch_os.py`). Standard
library only; each device is torn down afterwards unless you pass `--keep`.

## Next

- Fill in the log: module starts and stops, every transmit and target, captures by content
  hash. The position stamp is **wired end to end** — every entry carries the device position:
  a manual site fix via `set-location`, or a live **GNSS** fix read off a serial NMEA source
  (the 5G modem's GNSS, a `/dev/gnss*` node, or a USB puck pointed at by
  `$POMEGRANATE_GNSS_DEV`). A background poller reads NMEA (GGA/RMC) on an interval and caches
  the latest fix, so stamping a log entry never blocks on the serial line; a fix older than
  30 s is treated as stale (`location.py`).
