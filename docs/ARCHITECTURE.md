# Architecture

POMEGRANATE is one core service with modules behind it and two clients in front of it. The
core owns the hardware and the engagement; the modules do the work; the clients (the
on-device panel app and the web UI) only talk to the core's API. Nothing talks to a radio
except through the core.

```
   panel app (FlipCTL) ─┐
                         ├─►  pomegranated  ─►  modules  ─►  Linux wireless stack
   web UI ───────────────┘    (core service)               (nl80211/mac80211, hostapd,
                                                             wpa_supplicant, …)
```

## The core service: `pomegranated`

A systemd service on Flipper OS. It is the single owner of four things:

1. **The interfaces and their roles.** Every network interface — the 5G modem (`wwan`), the
   two Ethernet ports (`end0`/`end1`), the MT7921 (`wlan`), the USB gadget net, and any USB
   Wi-Fi adapters — is assigned a role, and the core brings it up to suit:

   | Role | Meaning |
   |---|---|
   | `uplink` | Carries internet. Gets the default route and is a NAT source for client zones. Several may exist; they are ordered (wired before 5G) so one fails over to the next. |
   | `management` | Hosts the API and SSH. In its own firewall zone; never reachable from a client or target zone. |
   | `audit` | A radio doing the work — put into the mode the running module needs (monitor, or AP). |
   | `target` | A network under test (a client LAN on an Ethernet port, or a joined Wi-Fi network). Isolated from management. |
   | `off` | Held down. |

2. **The engagement.** The scope and the log — see [ENGAGEMENT.md](ENGAGEMENT.md). The core,
   not the modules, decides whether a target is in scope.

3. **The firewall.** nftables zones, one per role class: `MGMT`, `UPLINK`, `CLIENTS`
   (rogue-AP clients), `TARGET`. Default drop; drops logged. `CLIENTS → UPLINK` is allowed
   and NATed, so a man-in-the-middle flow has a real path to the internet; `CLIENTS → MGMT`
   and `TARGET → MGMT` are dropped. The API's HTTP listener binds to `MGMT` addresses only,
   so it is unreachable from a client or target network whatever else is misconfigured.

4. **The API.** One surface, two transports: a Unix socket at `/run/pomegranate/api.sock`
   for the panel app and local tools, and HTTP on the management interface for the web UI.
   Both carry the same requests plus an event stream for the live recon picture and alerts.
   A token minted at first run gates every state-changing call. Rough shape:

   | Path | What |
   |---|---|
   | `/engagement` | The current engagement: scope, authorization reference, state. |
   | `/interfaces` | Interfaces and their roles; assign a role. |
   | `/recon` | The live picture: access points, clients, probes. |
   | `/modules` · `/modules/<name>` | List; configure, start, stop, status. |
   | `/events` | Stream of recon updates, findings and alerts. |
   | `/captures` · `/report` | Stored captures; a report built from the log. |

## Modules

A module is a component behind the core with a fixed lifecycle — `describe`, `configure`,
`start`, `stop`, `status` — that emits findings and captures back to the core as events. Its
`describe` declares what it needs and what it is, so the core can refuse to run it wrongly:

- `side`: `red`, `blue`, or `both`.
- `interfaces`: the roles it needs (e.g. an `audit` radio).
- `transmits`: whether it puts energy on the air (a rogue AP, deauth, an evil twin do; a
  monitor survey does not).

The planned set: **recon** (both; monitor survey), **rogue-AP**, **capture**
(handshake/PMKID), **portal**, **deauth**, **enterprise evil twin**, **WPA3 downgrade** (all
red), and the **detectors** (blue: rogue/evil-twin AP, deauth flood, Karma/MANA responder,
Pineapple-like behaviour).

**Scope is enforced at the core, once.** A transmitting or targeting module never chooses its
own targets freely: the core hands it only in-scope targets, or validates each target before
the module may act. One chokepoint decides what may be touched, so a bug in a module cannot
put it out of scope. This is the tool's central correctness property, not a module's option.

## Ours vs. the stack

The core, the module orchestration, the detection logic, the scope/log/report, and both UIs
are POMEGRANATE's own code. The radio primitives sit on Linux's own wireless stack — nl80211
/ mac80211 through a library, and standard userspace tools (`hostapd`/MANA, `wpa_supplicant`,
`hcxdumptool`, `mdk4`) where that is the native path. Which primitives we implement and which
we drive is decided per module and recorded in [PLAN.md](../PLAN.md) (M0). Standing on the
Linux stack is what "Flipper One native" means here; it is the opposite of a vendor's closed
firmware, not a wrapper around a competitor's tool.

## Processes

`pomegranated` runs as the supervising service. A module is either an in-process worker or a
supervised subprocess (for the ones that are a standard tool); the core starts, watches and
reaps them, and tears every radio back to a safe state on stop. During development the core
runs against **[FlipperOneEmu](https://github.com/KaraZajac/FlipperOneEmu)**'s simulated
airspace, so none of this needs hardware to build or test.
