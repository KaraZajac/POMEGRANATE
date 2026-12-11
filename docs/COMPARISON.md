# POMEGRANATE vs. the Hak5 WiFi Pineapple family

POMEGRANATE is a **clean-room** Wi-Fi security platform for the Flipper One — not a
port of Hak5's WiFi Pineapple (its PineAP engine is closed source). This note maps
our features against the Pineapple line, honestly, so we know where we are
genuinely different and where the shipping products are ahead.

## Read this first: the gap now is maturity, not features

The Pineapples are **mature, shipping hardware** with years of field use, a module
ecosystem, and fleet management. **POMEGRANATE is now feature-complete across
milestones M0–M8 plus a ten-item parity program** (as of December 2026) — but it is
developed **entirely against [FlipperOneEmu](https://github.com/KaraZajac/FlipperOneEmu)**,
the QEMU Flipper One, and **there is still no validation on real radios.**

So read every "✓" below as **built and verified in the emulator**, not proven on
silicon. In particular, the capabilities we call *live* — the rogue-AP MITM, WPA3
downgrade detection, the BLE scan, the enterprise evil twin — are proven over the
emulator's **modelled air**, which is not the same as RF against real clients. And a
few honest caveats remain *inside* the feature set:

- the enterprise twin runs a **bare EAP-MSCHAPv2** exchange today — the PEAP/TTLS
  **TLS tunnel is a refinement still to come**. The inner MSCHAPv2 is what leaks, and
  a client that validates the server refuses, so a capture *is* the finding either way;
- WPA3 handling is **downgrade/transition detection**, not an active SAE downgrade;
- SDR is **RX-only and preliminary**, not used yet.

This is therefore a comparison of our **design and emulator-verified capability**
against **proven, shipping products** — honest about both what we now do and what we
have not yet run on hardware. It is not a claim that POMEGRANATE is a drop-in
replacement today.

## The three Hak5 products, in one line each

- **WiFi Pineapple Mark VII** — the portable field unit. 2.4 GHz base radios
  (MediaTek MT7601U + MT7610U); **5 GHz only via the separately-sold MK7AC USB
  adapter**; no 6 GHz. Web-UI only (`http://172.16.42.1:1471`), no screen,
  USB-powered. ~$139–200.
- **WiFi Pineapple Enterprise** — the rack/bench unit. Multiple MT7612U **802.11ac
  (Wi-Fi 5)** radios, **native 2.4 + 5 GHz**, 8 antennas, Gigabit WAN/LAN,
  mains-powered, persistent storage. Same software as the Mark VII.
- **WiFi Pineapple Pager** (DEF CON 2025) — the handheld. **Tri-band 2.4 / 5 / 6 GHz
  + Bluetooth**, a 2.4″ color screen + D-pad, battery, GPS, "8th-gen PineAP". Runs
  standalone; also a "Virtual Pager" web UI (`http://172.16.52.1:1471`) and
  SSH/DuckyScript. ~$300. **This is the closest analogue to POMEGRANATE.**

All three run the same **PineAP** rogue-AP engine and are **WPA/WPA2-centric** — the
firmware stager states "Only WPA2 and WPA networks are supported," and WPA3 + 802.11w
(MFP) break their two headline techniques (deauth and Karma).

## Hardware & operation

| | Mark VII | Enterprise | Pager | **POMEGRANATE** (Flipper One) |
|---|---|---|---|---|
| Wi-Fi bands | 2.4 GHz (5 GHz via dongle) | 2.4 + 5 GHz | 2.4 + 5 + **6 GHz** | 2.4 + 5 + **6 GHz** (MT7921, Wi-Fi 6E) |
| Wi-Fi generation | Wi-Fi 4 / 5 (ac via dongle) | Wi-Fi 5 (ac) | Wi-Fi 6 / 6E | Wi-Fi 6E |
| Other radios | — | — | Bluetooth 5.2 | Bluetooth (live BLE recon), 5G modem (M.2), GPIO, optional SDR¹ |
| Standalone (no laptop) | ✗ (web-UI only) | ✗ (web-UI only) | ✓ screen + battery | ✓ on-device **panel** app |
| On-device screen | ✗ (1 LED) | ✗ (4 LEDs) | ✓ 2.4″ color | ✓ (the Flipper One's screen) |
| Web UI | ✓ | ✓ | ✓ (mirrors screen) | ✓ **served by the core itself** |
| Wired uplink/tap | ✗ | ✓ GbE WAN/LAN | USB-C Ethernet | ✓ 2× GbE, role-assignable — recon, DHCP inventory, inline bridge² |
| Open source | ✗ (PineAP closed) | ✗ | ✗ | ✓ **BSD-3, clean-room** |

¹ SDR is RX-only and preliminary on the Flipper One; not used yet.
² Wired L2 discovery, wired-recon, DHCP host-inventory and a two-port inline bridge
  (802.1X / NAC bypass) are **built and emulator-tested (M7 complete)** — not yet on
  real NICs.

## Red-team capabilities

| | Mark VII / Enterprise | Pager | **POMEGRANATE** |
|---|---|---|---|
| Recon / survey | ✓ | ✓ | ✓ (own radiotap + 802.11 parser; AP & station tables; probe / SSID pool) |
| Rogue AP / Karma (SSID pool, beacon response, "impersonate all") | ✓ PineAP | ✓ 8th-gen PineAP | ✓ rogue AP (**MITM "land" proven over the air**) + **`mana` pool-beacon (Karma/MANA)** — beacons the probe/SSID pool, each name from its own BSSID, answers directed probes, **scope-gated per SSID** (fail-closed) |
| Evil twin (PSK) | ✓ | ✓ | ✓ |
| Handshake capture (hashcat 22000) | ✓ | ✓ | ✓ |
| PMKID capture | ~ (CLI/community, not in GUI) | ✓ native | ✓ native |
| Enterprise 802.1X / EAP attack | ✓ MSCHAPv2 hash / GTC cleartext | ? (unconfirmed) | ✓ **live** — software WPA2-Enterprise AP runs 802.1X and captures MSCHAPv2 → NetNTLMv1; the finding is that the client did not validate the cert. **Bare EAP-MSCHAPv2 today; PEAP/TTLS tunnel to come** |
| Bluetooth / BLE recon | ✗ | ✓ (BT 5.2) | ✓ **live HCI LE scan** over the shared BT air |
| Captive / evil portal | ~ community module | ~ via payloads (not a built-in) | ✓ built-in (DNS + portal + DHCP "lands" a client; MITM proven over the air); **a clean-room template library** (sign-in / email / voucher / update / terms) |
| Client data monitoring ("data wall") | ✓ marquee live view | ✓ | ✓ **data wall** — a landed client's cleartext off the AP interface (DNS lookups, HTTPS hosts by TLS SNI, plain-HTTP URLs / cookies / POST bodies), plaintext to on-device evidence and only a **redacted** summary to the live view/log; **raw pcap export** of the client zone |
| Active client recon (port scan) | ✓ nmap module | ✓ | ✓ **client scanner** — a **scope-gated** TCP connect sweep of landed clients (open ports by service); a transmitter, so every target passes the core's transmit gate |
| Signal tracking / device location | ~ recon logging | ✓ | ✓ **signal tracker** — sits on a target's channel and reads RSSI over time into a warmer/colder trend, to walk a device (or a rogue AP) down |
| Deauthentication | ✓ (blocked by MFP/WPA3/DFS) | ✓ (same limits) | ✓ **scope-gated** (same physical MFP/WPA3 limits) |
| WPA3 posture | ✗ not supported | partly | ~ **downgrade/transition detection, proven over the air** (reads RSN/AKM, flags WPA2+WPA3 transition nets); no active SAE downgrade |

## Blue team, discipline, workflow & reporting — where POMEGRANATE diverges by design

| | Mark VII / Enterprise / Pager | **POMEGRANATE** |
|---|---|---|
| **Blue / detection side** | ✗ none (red-only tools) | ✓ **evil-twin/rogue-AP (`apwatch`), deauth-flood (`deauthwatch`) and Karma/MANA-responder (`manawatch`) detectors** — it detects the very attacks it (and the Pineapple) can run, over the same recon survey |
| **Scope gating** | Allow/Deny filters on PineAP targeting | ✓ **engagement scope** (ssid/bssid/client/net/channel), **deny-wins, fail-closed** — a transmitting module asks the core once and cannot widen it |
| Campaigns & automation | ✓ campaigns + DuckyScript payloads | ✓ **templated campaigns** + **on-device payloads** (scriptable automation) |
| Evidence / reporting | Campaigns + JSON/HTML loot reports; Cloud C2 exfil | ✓ **append-only engagement log** → one **Markdown client report** (authorization + scope on the cover, timeline, captures by hash); same report from `pomctl report`, the panel and the web UI; optional **webhook deliver** to a collector |
| Credential handling | loot files on device | ✓ plaintext stays on-device evidence; only a **username + content hash** reach the API/log/report |
| Geolocation of evidence | ~ (Pager has GPS) | ✓ **geotag** the evidence trail (device position) + **WiGLE CSV export** of the survey |
| Firewall isolation | — | ✓ per-role nftables zones (a client/target network can never reach management) |
| Fleet management | ✓ **Hak5 Cloud C2** (mature, hosted) | ~ **bounded self-hosted C2 agent** — off until enrolled, talks only to the operator's own server, can trigger only a bounded task set; not a mature hosted cloud |
| Module / plugin ecosystem | ✓ mature (`hak5/pineapple-modules`) | ~ **plugin mechanism** (drop-in `Module` files, loaded at startup); no populated store/community yet |

## Where the Pineapple is clearly ahead (today)

- **It ships and is proven on real radios.** POMEGRANATE has **no hardware
  validation** — this is the real gap, and no amount of emulator work closes it.
- **Mature ecosystem + hosted Cloud C2.** We have the plugin *mechanism* and a
  *self-hosted* C2 agent, but not Hak5's years-deep module repo or managed cloud fleet.
- **The Pager** already delivers the handheld / standalone / 6 GHz / BT / GPS story in
  a **polished, shipping** product; POMEGRANATE aims at the same shape but is
  emulator-only.
- **Turnkey field polish** — years of use, one-click modules, a tester doesn't think
  about the plumbing.

## Where POMEGRANATE is different by design

- **Newer hardware target.** Wi-Fi **6E / 6 GHz** (MT7921) like the Pager, well past
  the Mark VII/Enterprise's Wi-Fi 5 ceiling; plus **2× GbE wired** (recon, inventory,
  inline bridge) and a 5G modem to assign as **roles**, not fixed jobs.
- **WPA3-era focus.** The Pineapple is WPA/WPA2-centric and defeated by WPA3 + MFP;
  POMEGRANATE treats WPA3 transition/downgrade and MFP as first-class (detection,
  proven over the air today; the active attack surface is the roadmap).
- **Red *and* blue in one tool.** The Pineapples are red-only. POMEGRANATE detects
  rogue APs, evil twins and deauth floods from the same survey — a sibling of
  counter-surveillance work (Rayhunter/VIGIL).
- **Scope, evidence and the report are the spine, not an add-on.** Fail-closed scope
  at the core, an append-only log, and a client report built from it — the shape a
  professional, authorized engagement actually needs.
- **Open and clean-room.** BSD-3, on Linux's own wireless stack
  (nl80211/mac80211/hostapd/wpa_supplicant), no closed firmware.

## Bottom line

On **capability**, POMEGRANATE has reached **Pager-class parity across the red-team
surface** — recon, rogue AP / Karma, evil twin, handshake + PMKID, a live enterprise
EAP twin, BLE recon, captive portal (with a template library), deauth, a **client data
wall** with pcap export, a **scope-gated client port scanner**, and a **signal tracker**
— and goes **beyond the whole Pineapple line** on a **blue detection side**, **fail-closed
scope and evidence discipline**, a **wired side**, **self-hosted fleet + plugins**, and an
**open, clean-room** design on newer Wi-Fi 6E hardware. It is feature-complete across
M0–M8 plus the parity program, every piece emulator-verified.

The honest gap is **maturity**: the Pineapples ship and are field-proven on real
silicon, with a deep ecosystem and hosted fleet management; POMEGRANATE is, for now,
proven only in the QEMU Flipper One. Closing that gap means **hardware** — real
radios, real clients, real RF — not more features.

## Sources

Hak5 documentation (documentation.hak5.org) for the WiFi Pineapple, WiFi Pineapple
Enterprise and WiFi Pineapple Pager; independent hardware teardowns (iFixit) and
reseller spec sheets (Lab401); product and press coverage of the Pager's DEF CON
2025 launch. Figures were cross-checked across these because Hak5's shop was
rate-limiting automated access at the time of writing. Treat the few items marked
"unconfirmed" accordingly.
