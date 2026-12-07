<p align="center">
  <img src="images/banner.png" alt="POMEGRANATE — a Flipper One–native Wi-Fi security platform" width="820">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/license-BSD--3--Clause-89b4fa?style=flat-square" alt="License: BSD-3-Clause">
  <img src="https://img.shields.io/badge/platform-Flipper%20One-f38ba8?style=flat-square" alt="Platform: Flipper One">
  <img src="https://img.shields.io/badge/python-stdlib%20only-cba6f7?style=flat-square" alt="Python: standard library only">
  <img src="https://img.shields.io/badge/tests-40%20suites%20passing-a6e3a1?style=flat-square" alt="Tests: 40 suites passing">
  <img src="https://img.shields.io/badge/status-emulator--verified-fab387?style=flat-square" alt="Status: emulator-verified">
</p>

<p align="center">
  <b>Reconnaissance, rogue–access-point and client attacks, and the detection of all of them</b><br>
  — run from the device's own screen or a browser. <b>Red and blue, in one tool.</b>
</p>

> [!WARNING]
> **Authorized use only.** This is tooling for authorized penetration testing and defensive
> research. Transmitting, deauthenticating, or impersonating networks you do not own or have
> **written permission** to test is illegal in most jurisdictions. Every attack module is
> gated by an engagement **scope** and refuses out-of-scope targets — but you are responsible
> for staying within your authorization and your local radio regulations.

---

## Why

A pomegranate is a grenade — the weapon took its name from the fruit, for its shape and its
scatter of seeds. Hak5's Wi-Fi **Pineapple** is the same grenade joke in another fruit.
POMEGRANATE is **not** a port of the Pineapple (its PineAP engine is closed source) but a
clean-room tool of our own, built for the [Flipper One](https://flipper.net/pages/flipper-one)
— a Rockchip RK3576 running mainline-Linux Flipper OS — around the hardware it actually has:
the MediaTek **MT7921 Wi-Fi 6E** radio (2.4 / 5 / 6 GHz), **two Gigabit Ethernet** ports, an
**M.2 5G** modem, USB, and the GPIO header. It stands on Linux's own wireless stack —
nl80211 / mac80211, `hostapd`, `wpa_supplicant` — not on any vendor's closed firmware.

It is written in the **Python standard library only**, and the entire platform is developed
and tested against a QEMU emulator ([FlipperOneEmu](https://github.com/KaraZajac/FlipperOneEmu)),
so it can be built with no hardware. For how it maps against the Pineapple line, feature by
feature, see **[docs/COMPARISON.md](docs/COMPARISON.md)**.

---

## The web UI

One **core service** owns the radios, their roles, the engagement scope and the firewall, and
exposes a single API. The on-device panel and this browser UI are both just clients of it — so
the Flipper works standalone, and the browser is for the deep work. The web UI is a single
self-contained page served by the core over a management-only transport, themed in Catppuccin
(dark **Mocha** / light **Latte**).

<p align="center">
  <img src="images/dashboard.png" alt="POMEGRANATE web UI — dashboard" width="900">
</p>

<table>
<tr>
<td width="50%" valign="top">
  <img src="images/data-wall.png" alt="Data wall"><br>
  <b>🧱 Data wall</b><br>
  A landed client's cleartext off the AP interface — DNS lookups, HTTPS hosts by TLS SNI, and
  plain-HTTP URLs. Cookies &amp; bodies stay as on-device evidence; the live view is redacted.
</td>
<td width="50%" valign="top">
  <img src="images/client-scan.png" alt="Client scan"><br>
  <b>🎯 Client scan</b><br>
  A scope-gated, nmap-style TCP connect sweep of the landed clients — open ports by service.
  A transmitter, so every target passes the core's transmit gate first.
</td>
</tr>
<tr>
<td width="50%" valign="top">
  <img src="images/signal-tracker.png" alt="Signal tracker"><br>
  <b>📡 Signal tracker</b><br>
  Sit on a target's channel and read its RSSI over time into a warmer/colder trend — walk a
  device (or a rogue AP) down. Live meter and sparkline.
</td>
<td width="50%" valign="top">
  <img src="images/portal.png" alt="Captive portal editor"><br>
  <b>🪪 Captive portal</b><br>
  A clean-room template library (sign-in / email / voucher / update / terms) with a live
  preview of exactly what a landed client sees.
</td>
</tr>
<tr>
<td width="50%" valign="top">
  <img src="images/recon.png" alt="Recon"><br>
  <b>📶 Recon</b><br>
  The monitor-mode survey both sides read from: an access-point table (SSID, channel, band,
  security, signal) and a station table, on our own radiotap + 802.11 parser.
</td>
<td width="50%" valign="top">
  <img src="images/scope.png" alt="Scope editor"><br>
  <b>🛡️ Scope</b><br>
  The engagement's allow/deny lists by SSID / BSSID / client / net / channel — deny-wins,
  fail-closed. A transmitting module asks the core once and cannot widen it.
</td>
</tr>
</table>

More on the web UI → **[docs/WEBUI.md](docs/WEBUI.md)**.

---

## On the device

The Flipper's own screen runs a **FlipCTL panel app** — a full client of the core over its Unix
socket — so the device works standalone with no laptop. Soft keys cycle an overview (engagement,
recon, running modules, the blue detectors' threats worst-first), drill-downs into recon, module
start/stop, and the captures by content hash.

<p align="center">
  <img src="images/panel.png" alt="POMEGRANATE on-device panel — overview, access points and modules" width="860">
</p>

The three screens above are **real captures off the emulated Flipper One's LCD** — the panel
app running under FlipCTL's Python runtime, driven over the core's Unix socket, with recon
surveying the emulator's synthetic air. More on the panel → **[docs/PANEL.md](docs/PANEL.md)**.

---

## Red and blue, from one survey

The same radio survey feeds both sides.

**🔴 Red** — a **rogue access point** (MANA-style, answering probed and broadcast networks);
**handshake / PMKID capture** in hashcat 22000 format; a built-in **captive / evil portal** with
a template library; **DHCP** that *lands* a client and a firewall that redirects it; a live
**enterprise (802.1X/EAP) evil twin** that captures MSCHAPv2 from a client that doesn't validate
the server cert; **scope-gated deauthentication**; **WPA3 transition-mode downgrade** detection; a
**data wall** of client cleartext (+ raw **pcap** export); a scope-gated **client port scanner**;
and a **signal tracker** to locate a device. A **wired** side does LLDP/CDP recon and a transparent
**inline bridge** (802.1X / NAC bypass) across the two Ethernet ports.

**🔵 Blue** — detection of the above in the air around you: **evil-twin / rogue-AP** lures
(`apwatch`) and **deauth floods** (`deauthwatch`), reasoned over the very same recon survey, with
alerts on the device's screen. A sibling of counter-surveillance work (VIGIL, Rayhunter) that can
run alongside them.

Everything that transmits passes **one chokepoint** at the core: there must be an open engagement
that may transmit, and the target must be in scope — fail-closed, and logged. Captured plaintext
stays on the device as evidence; only a username and a content hash reach the API, the log and the
report.

Red detail → **[docs/RED.md](docs/RED.md)** · Blue detail → **[docs/BLUE.md](docs/BLUE.md)**

---

## Every interface is a role

The Flipper One is a networking multi-tool with several radios and ports at once. POMEGRANATE
treats each interface as a **role you assign for an engagement**, not one fixed job:

| Interface | Default role | Other roles |
|---|---|---|
| 5G modem (M.2) | Internet uplink | — |
| Ethernet 1 | Management (web UI, SSH) | Target LAN for wired recon |
| Ethernet 2 | Wired internet (preferred over 5G when it has a link) | Target LAN; or an inline tap paired with port 1 |
| Wi-Fi (MT7921) | Audit radio: recon, rogue AP, capture | Wi-Fi uplink when not auditing |
| USB-C | Management (its own USB network + DHCP) | — |
| USB Wi-Fi adapter(s) | Extra audit radios | A management AP for your phone |

---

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

One core service owns the interfaces, their roles, the scope and the firewall zones, and exposes a
single API. Each feature — recon, rogue AP, portal, capture, deauth, the data wall, the detectors —
is a **module** behind that API; the panel and the web UI are both clients of it.

Design → **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** · Core → **[docs/CORE.md](docs/CORE.md)**

---

## Scope & evidence

POMEGRANATE acts only within a **defined engagement**. Every run has a scope — the BSSIDs, SSIDs,
networks and clients it may touch — and attack modules refuse targets outside it (deny-wins,
fail-closed: an empty allow-list means nothing is in scope). Every action is logged, captures are
stamped with time and, where the modem gives a fix, position, and the **client report** is built
from that log — the authorization and scope on the cover, a timeline, and the captures by hash.

Engagement model → **[docs/ENGAGEMENT.md](docs/ENGAGEMENT.md)**

---

## Install

On a Flipper One, one script installs the core, the `pomegranated` / `pomctl` launchers, and a
systemd service; first run records the operator's authorization affirmation and opens a scoped
engagement:

```sh
sudo packaging/install.sh      # idempotent; upgrades in place
pomctl setup                   # shows the terms, opens an engagement, records authorization
pomctl status                  # the core is up
```

The on-device panel ships as a FlipCTL app through an `apps.toml` channel. Full detail (service,
uninstall, the own channel) → **[docs/PACKAGING.md](docs/PACKAGING.md)**.

---

## Developed in an emulator

The whole platform is built and verified in the **QEMU Flipper One**
([FlipperOneEmu](https://github.com/KaraZajac/FlipperOneEmu)) — a shared Wi-Fi air where emulated
Flippers hear each other, the device as an access point, frame injection, and reactive clients, so
two Flippers can meet red against blue. Host-side unit suites run in well under a second each; the
integration checks boot the emulated device and drive the real Unix-socket API inside it.

```sh
for t in tests/*_unit.py; do python3 "$t"; done     # 40 host suites, standard library only
python3 tests/parity_check.py                        # the modules on a running emulated Flipper One
```

> **Status — honest.** Feature-complete across the milestones and the parity program, **but
> unproven on real radios.** Several pieces are explicitly modelled or detection-only: the
> enterprise twin runs bare EAP-MSCHAPv2 (PEAP/TTLS to come); WPA3 is downgrade *detection*, not an
> active SAE attack; the inline-bridge NAC bypass needs a real 802.1X switch; SDR is RX-only.
> Closing that gap is **hardware** — real radios, real clients, real RF — not more features. See
> **[PLAN.md](PLAN.md)** for the order of work.

---

## Documentation

| Area | Document |
|---|---|
| System design, the module framework | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| The core service (roles, scope, firewall, API) | [docs/CORE.md](docs/CORE.md) |
| The engagement model (scope, log, report) | [docs/ENGAGEMENT.md](docs/ENGAGEMENT.md) |
| Recon — the shared survey | [docs/RECON.md](docs/RECON.md) |
| Red modules (rogue AP → portal → data wall → tracker) | [docs/RED.md](docs/RED.md) |
| Blue modules (`apwatch`, `deauthwatch`) | [docs/BLUE.md](docs/BLUE.md) |
| The wired side (recon + inline bridge) | [docs/WIRED.md](docs/WIRED.md) |
| The web UI | [docs/WEBUI.md](docs/WEBUI.md) |
| The on-device panel | [docs/PANEL.md](docs/PANEL.md) |
| Packaging & install | [docs/PACKAGING.md](docs/PACKAGING.md) |
| On-device payloads | [docs/PAYLOADS.md](docs/PAYLOADS.md) |
| Drop-in plugins | [docs/PLUGINS.md](docs/PLUGINS.md) |
| Self-hosted fleet / C2 agent | [docs/FLEET.md](docs/FLEET.md) |
| vs. the WiFi Pineapple family | [docs/COMPARISON.md](docs/COMPARISON.md) |
| Emulator bring-up (M1) | [docs/EMULATOR-M1.md](docs/EMULATOR-M1.md) |

---

## License

BSD-3-Clause ([LICENSE](LICENSE)). The Linux wireless tools it builds on keep their own licenses
and are not part of this repository.

<sub>The on-device panel screenshots are real captures off the emulated Flipper One's LCD; the
web UI screenshots are of the live page, rendered with representative engagement data.</sub>
