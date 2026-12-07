# POMEGRANATE

A Flipper One–native Wi-Fi security platform: reconnaissance, rogue–access-point and
client attacks, and the detection of all of them — run from the device's own screen or a
web UI. Red and blue in one tool.

It is built from the ground up for the [Flipper One](https://flipper.net/pages/flipper-one)
(a Rockchip RK3576 running Flipper OS, mainline-Linux Debian), around the hardware the
device actually has: the MediaTek MT7921 Wi-Fi 6E radio (2.4 / 5 / 6 GHz), two Gigabit
Ethernet ports, an M.2 5G modem, USB, and the GPIO header. It stands on Linux's own
wireless stack — nl80211 / mac80211, `hostapd`, `wpa_supplicant` — not on any vendor's
closed firmware.

## The name

A pomegranate is a grenade: the weapon took its name from the Old French *(pomme)
grenade*, the fruit, for its shape and its scatter of seeds. Hak5's Wi-Fi *Pineapple* is
the same grenade joke in another fruit. POMEGRANATE is **not** a port of the Pineapple —
its PineAP engine is closed source — but a clean-room tool of our own, designed for
hardware the Pineapple never had. For how the two lines compare, feature by feature
(honestly — they ship and are field-proven; this is early and emulator-only), see
[docs/COMPARISON.md](docs/COMPARISON.md).

## The idea

The Flipper One is a networking multi-tool with several radios and ports at once. Flipper's
own demo ran two Ethernet uplinks, a 5G modem, two LANs, VPN tunnels and a Wi-Fi access
point together in about 400 MB of RAM. POMEGRANATE treats every interface as a role you
assign for an engagement, rather than one fixed job:

| Interface | Default role | Other roles |
|---|---|---|
| 5G modem (M.2) | Internet uplink | — |
| Ethernet 1 | Management (web UI, SSH) | Target LAN for wired recon |
| Ethernet 2 | Wired internet (preferred over 5G when it has a link) | Target LAN; or an inline tap paired with port 1 |
| Wi-Fi (MT7921) | Audit radio: recon, rogue AP, capture | Wi-Fi uplink when not auditing |
| USB-C | Management (the device's USB network has its own DHCP) | — |
| USB Wi-Fi adapter(s) | Extra audit radios | A management access point for your phone |

So the usual engagement layout — 5G for internet, one wired port for management, the other
for a hard-wired uplink or a target LAN, and the Wi-Fi free for the audit — is one
configuration among several, not baked in.

## Red and blue, from the start

The same radio survey feeds both sides.

**Red** — rogue access point (MANA-style, answering probed and broadcast networks), handshake
and PMKID capture, captive-portal / evil-portal flows, scope-gated deauthentication,
enterprise (802.1X/EAP) evil twins that test whether a client validates the server
certificate and leaks a crackable identity/hash, and WPA3 transition-mode downgrade.

**Blue** — detection of all of the above in the air around you: rogue and evil-twin access
points, deauthentication floods, Karma/MANA-style responders, and Pineapple-like behaviour,
with alerts on the device's screen. It is a sibling of the counter-surveillance work
([VIGIL](https://github.com/KaraZajac), Rayhunter) and can run alongside them.

Modern reality shapes the priorities: classic Karma is mostly dead (phones no longer probe
saved networks by name and they randomise MACs), so the weight is on enterprise evil twins,
PSK strength from captured material, WPA3 downgrade, and guest-network / captive-portal
isolation testing.

## Scope and evidence

POMEGRANATE acts only within a defined engagement. Every run has a **scope** — the BSSIDs,
SSIDs, networks and clients it is allowed to touch — and the attack modules refuse targets
outside it. Every action is logged, and captures are stamped with time and, where the modem
gives a fix, position (the engagement log is what a client's report is built from). This is
not a safety veneer; it is how a professional wireless tool is expected to work.

**Authorized use only.** This is tooling for authorized penetration testing and defensive
research. Transmitting, deauthenticating, or impersonating networks you do not own or have
written permission to test is illegal in most jurisdictions. You are responsible for staying
within your authorization and your local radio regulations.

## Architecture

```
            ┌────────────── panel app (FlipCTL, on the screen) ──────────────┐
            │                                                                 │
   web UI ──┼──► pomegranated (core service) ──► modules ──► Linux wireless   │
            │       · owns the interfaces + their roles      stack (nl80211,  │
            │       · holds the engagement scope             mac80211,        │
            │       · one API; everything else is a client   hostapd, …)      │
            │       · firewall zones per role                                 │
            └─────────────────────────────────────────────────────────────────┘
```

One core service owns the interfaces, their roles, the scope and the firewall zones, and
exposes a single API. Each feature — recon, rogue AP, portal, capture, deauth, MITM, and the
blue-side detectors — is a module behind that API. The on-device panel app and the web UI are
both just clients of it, so the device works standalone and the browser is for the deep work.

## Emulator

POMEGRANATE is developed against **[FlipperOneEmu](https://github.com/KaraZajac/FlipperOneEmu)**,
the QEMU Flipper One, so the whole thing can be built and tested with no hardware. The
emulator work this needs — the MT7921's access-point mode and frame injection, and simulated
client devices that probe, join, drop on deauth and handshake like real phones and laptops —
lands in FlipperOneEmu (it already models the chip's station, monitor and SDR modes). Two
emulated Flipper Ones can then share one simulated airspace: one running POMEGRANATE's red
side, the other its blue side, each testing the other.

## Status

Far along in the emulator, still unproven on hardware. **M1 is done** — the emulator carries
POMEGRANATE: a shared Wi-Fi
air where emulated Flipper Ones hear each other, the device as an access point, frame
injection, reactive client devices, and two Flippers meeting red against blue (the work is in
[FlipperOneEmu](https://github.com/KaraZajac/FlipperOneEmu); see
[docs/EMULATOR-M1.md](docs/EMULATOR-M1.md)).

**M2 — the core service — is built.** `pomegranated` owns the device's interfaces and
their roles, holds the engagement scope (allow/deny, deny-wins, fail-closed), and serves one
API over two transports: a local Unix socket and HTTP bound to the management interface only,
with a first-run token gating every state-changing call. It puts each interface in an
nftables firewall zone by its role (default-drop; a client or target network can never reach
management), and routes a rogue AP's clients out through whichever uplink is up — wired
preferred over the 5G modem — turning on forwarding and letting the kernel fail over by route
metric, the path out that the firewall's NAT completes. `pomctl` is its first client. It runs
and is tested inside the emulated Flipper One, no hardware needed. See
[docs/CORE.md](docs/CORE.md).

**M3 is done** — recon, the first module: a monitor-mode survey that hops channels across the
bands and keeps the live picture the rest of POMEGRANATE reads from — an access-point table
(SSID, channel, band, security, signal) and a station table (the SSIDs clients probe, who they
associate with, the device names they leak), on POMEGRANATE's own radiotap + 802.11 parser. It
also sets the module framework — `describe` / `configure` / `start` / `stop` / `status` — that
every later feature follows. See [docs/RECON.md](docs/RECON.md).

**M4 — the red modules — is done**, starting with the **rogue access point**: it raises an
access point on the audit radio (impersonating a network so clients associate and a
man-in-the-middle flow runs behind it) — but only after the core's transmit gate agrees, which
it does only inside an engagement that may transmit and only for an SSID in scope, fail-closed
and logged. It is the first transmitting module, and the whole spine carries it: the scope
gate, the firewall's client zone, the uplink NAT, and recon's picture. **Deauthentication** is
there too — a scope-gated flood that clears a BSS or targets one client, to move clients onto
the rogue AP — and **handshake / PMKID capture**, which listens for the WPA 4-way handshake and
the RSN PMKID and writes them in hashcat's 22000 format for off-device cracking, each stamped
into the log by content hash. Behind the rogue AP sits the **captive / evil portal** — a DNS
responder that resolves every name to the device and a web server that answers the operating
systems' captive-portal probes, serves a sign-in page, and captures what a client submits (the
plaintext kept as on-device evidence; only a username and a hash reach the log). A small
stdlib **DHCP** server then *lands* a client on it — handing an associated client an address
with the device as its router and DNS — while the firewall admits the client zone to the
portal and redirects its stray DNS and HTTP there, so the whole man-in-the-middle flow is
continuous: associate, lease, land, harvest, and out through the uplink. For **enterprise**
networks there is the **live evil twin** — a software WPA2-Enterprise access point that stands the
SSID on the audit radio, runs the 802.1X exchange, and captures the MSCHAPv2 a non-validating client
leaks as a crackable NetNTLMv1 hash; the capture itself is the finding that the client did not
validate the server certificate, and a client that *does* validate refuses and leaks nothing (the
live AP runs **bare EAP-MSCHAPv2** today — the PEAP/TTLS tunnel is a refinement still to come).
And a **WPA3 transition-mode downgrade** test reads each network's RSN element in full — its AKM
suites and whether management-frame protection is required — and flags the networks in WPA2/WPA3
transition mode, the ones a WPA2-only twin can lure a WPA3 client down from — proven over the air
against a real transition AP; the rogue-AP land-and-MITM flow is proven over the air too, emulated
IP clients routed out through the uplink. Riding that flow is the **data wall** — receive-only, it
reads a landed client's cleartext off the AP interface (the domains it looks up, the HTTPS hosts it
reaches by TLS SNI, and plain-HTTP URLs, cookies and POST bodies), with the plaintext kept as
on-device evidence and only a redacted summary reaching the live view and the log. Its active
counterpart is the **client scanner** — a scope-gated, nmap-style TCP connect sweep of the landed
clients that reports each one's open ports by service; being a transmitter, every target passes
the core's transmit gate before a socket opens. And the **signal tracker** locates a device
physically: it sits on a target's channel and reads the RSSI of every frame to or from it,
smoothing the trend into warmer/colder — the same hunt whether you are red (find a client) or
blue (find a rogue AP). See [docs/RED.md](docs/RED.md).

**M5 — the blue side — is done.** The first blue module, the **evil-twin /
rogue-access-point detector** (`apwatch`), reasons over the very same recon
survey the red side does: it watches the live access-point picture and flags a
single SSID advertised with mismatched security — an OPEN twin of a secured
network, or a WPA2 twin of a WPA3 one — as an evil-twin lure, while staying quiet
on genuine, consistently-configured networks (no false positives on the
emulator's four real APs). It owns no radio and transmits nothing — the blue
mirror of the rogue AP, raising findings and logging alerts instead of putting
energy on the air. The shared recon picture both sides read is in place
(`Daemon.recon_picture()`), and the loop the whole project is built around now
runs over the air: on two emulated Flipper Ones sharing one airspace, red raises
an OPEN twin of a legitimate secured network on one while blue catches it on the
other — `apwatch` raising a high `open-twin` finding from `recon`'s survey of the
shared air. A second detector, **deauthwatch**, is the blue pair of the red
deauthentication module — recon now records the deauth/disassoc frames it hears
per BSS, and deauthwatch flags a flood (proven over the air too: red floods a BSS
on one Flipper, blue catches it on the other). See [docs/BLUE.md](docs/BLUE.md).

**M6 — the clients — is done.** The first of the two front-ends is the
on-device **panel app** (`apps/panel.fap.py`), a FlipCTL app on the Flipper's own
screen, so the device works standalone. It is a full client of the core over its
Unix socket, in five screens the soft keys cycle through: an **overview**
(engagement, recon's picture, running modules, and the blue detectors' threats
worst-first), **drill-downs** into recon's access points and stations,
**start/stop** of any module (the core's gate still deciding), and the
**captures** — handshakes, PMKIDs, captive-portal logins, and enterprise (EAP)
credentials, by content hash, never the plaintext. Its view logic and socket
client are pure and host-tested, and it is confirmed rendering and navigating on
the emulated Flipper One. See [docs/PANEL.md](docs/PANEL.md).

The second client, the **web UI**, came next — and it is **served by the core
itself**, over the management-only HTTP transport, so the browser is for the deep
work while the device still stands alone. It is a single self-contained page (no
external resources, for an offline device) that is a browser client of `POST /api`
exactly as the panel is a socket client. The first increment is the read-only
dashboard: the engagement and recon / uplink / firewall status, the blue
detectors' threats worst-first, every module's side and state, recon's full
access-point and station tables, and the captures by content hash — polled live
and rendered XSS-safe. Being plain HTTP, it is fully host-tested end to end over a
loopback core, no emulator, with the rendering confirmed in a browser. It can now
also **start and stop any module**, **edit the engagement's scope**, and **design
the captive / evil portal's sign-in page** from the browser: a per-tab unlock takes
the first-run token (from `pomctl token`, kept in the tab and sent as a bearer,
never written back into the page); each module row gets a Start/Stop button (the
core's transmit gate still decides — a refusal just toasts), the scope's allow/deny
lists (by `ssid` / `bssid` / `client` / `net` / `channel`) are removable chips with
an add row (`scope.add` / `scope.remove`), and the portal page's title and message
are edited with a live preview of what a landed client sees, saved through
`module.configure`. Finally the **engagement report** — the client deliverable the
core builds from the log (the authorization and scope on the cover, a timeline of
what was done, and the captures by content hash) — is generated and downloaded as
Markdown from the browser, the same document `pomctl report` prints. With it the
web UI (M6) is complete — a single self-contained page themed in Catppuccin (Mocha dark, Latte
light). See [docs/WEBUI.md](docs/WEBUI.md).

**M7 — the wired side — is done.** POMEGRANATE's two Ethernet ports do wired
reconnaissance and host a transparent inline bridge. Wired recon (`wired.py` and
the `wired-recon` module) listens on a port in the target role and builds a live
picture from what a switch and its neighbours put on the wire: the LLDP and CDP
neighbours (the switch, its model, the port you are on, its native VLAN and
management address), the VLANs seen, the network a DHCP offer reveals, and a
passive inventory of the segment's IP hosts — POMEGRANATE's own clean-room
Ethernet / LLDP / CDP parser, transmitting nothing. The **inline bridge**
(`bridge.py`) is the red wired module: dropped between a victim device and its
wall port, it bridges the two Ethernet ports transparently and forwards the
victim's 802.1X so the switch sees only the victim — a NAC-bypass insertion —
scope-gated at the core like every transmitting module, with no address of its
own and the victim's MAC learnt from the wire. All host-tested and driven on the
emulated Flipper One (the second Ethernet port wired to a stream socket), with
the live bypass against a real 802.1X switch flagged as needing a NAC the
emulator has no model of. See [docs/WIRED.md](docs/WIRED.md).

**M8 — packaging — makes it ship.** POMEGRANATE installs onto a Flipper One with
one script (`packaging/install.sh`): the core package, the `pomegranated` /
`pomctl` launchers, and a systemd service that runs the core as root and lets
systemd own `/run/pomegranate` and `/var/lib/pomegranate` — idempotent (it
upgrades in place), with a clean uninstall that keeps the engagement evidence.
First run is one step: `pomctl setup` shows the authorization terms, opens a
scoped engagement, and records the operator's **affirmation** of authorization —
operator, terms version, a hash of the terms, timestamped — into the log and onto
the report cover (recorded as evidence, not a second gate: transmitting still
turns on the authorization reference and a non-empty allow-scope). And the panel
ships as a FlipCTL app through an `apps.toml` channel — the official catalogue, or
our own (`packaging/build-channel.py`) for when it will not carry offensive
tooling. See [docs/PACKAGING.md](docs/PACKAGING.md).

**Beyond the milestones, a parity program** closes the distance to the shipping Pineapples feature
by feature, all emulator-verified: the EAP server state machine and the probe / **SSID pool** behind
Karma/MANA answering; **templated campaigns** and **on-device payloads** for scriptable automation;
**webhook delivery** of the report to a collector; a bounded **self-hosted C2 agent** (off until
enrolled, talking only to the operator's own server, a fixed task set and never arbitrary ops); a
drop-in **plugin** mechanism (a `Module` file in the plugins directory loads and runs like a
built-in); **geotagging** of the evidence trail and a **WiGLE CSV export** of the survey; and **live
Bluetooth / BLE recon** over an HCI LE scan. See [docs/COMPARISON.md](docs/COMPARISON.md) for how
the whole platform maps against the Pineapple line.

With that, POMEGRANATE is **feature-complete across M1–M8 and the parity program** — but everything
above is built and verified **in the QEMU Flipper One
([FlipperOneEmu](https://github.com/KaraZajac/FlipperOneEmu)), with no validation on real radios
yet.** Several pieces are explicitly modelled or detection-only rather than RF-proven: the
enterprise twin runs bare EAP-MSCHAPv2 (the PEAP/TTLS tunnel is still to come); WPA3 is downgrade
*detection*, not an active SAE attack; the inline-bridge NAC bypass needs a real 802.1X switch the
emulator cannot model; SDR is RX-only. Closing that gap is **hardware** — real radios, real clients,
real RF — not more features.

See [PLAN.md](PLAN.md) for the order of work.

## License

BSD-3-Clause ([LICENSE](LICENSE)). The Linux wireless tools it builds on keep their own
licenses and are not part of this repository.
