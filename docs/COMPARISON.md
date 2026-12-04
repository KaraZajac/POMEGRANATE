# POMEGRANATE vs. the Hak5 WiFi Pineapple family

POMEGRANATE is a **clean-room** Wi-Fi security platform for the Flipper One — not a
port of Hak5's WiFi Pineapple (its PineAP engine is closed source). This note maps
our features against the Pineapple line, honestly, so we know where we are
genuinely different and where the shipping products are ahead.

## Read this first: the maturity gap

The Pineapples are **mature, shipping hardware** with years of field use, a module
ecosystem, and fleet management. **POMEGRANATE is early** (milestones M1–M6) and is
developed entirely against **[FlipperOneEmu](https://github.com/KaraZajac/FlipperOneEmu)**,
the QEMU Flipper One — **there is no hardware validation yet.** Several pieces are
modelled or detection-only rather than proven on real radios (e.g. the enterprise
evil twin parses EAP and emits the crackable hash but the *live* 802.1X server is
still to come; the wired side is unbuilt). So this is a comparison of **design and
capability intent** against **proven products** — not a claim that POMEGRANATE is a
drop-in replacement today. Where a row below says we "have" something, it means it
is built and host-tested in the emulator, with that caveat.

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
| Other radios | — | — | Bluetooth 5.2 | 5G modem (M.2), BT/GPIO, optional SDR¹ |
| Standalone (no laptop) | ✗ (web-UI only) | ✗ (web-UI only) | ✓ screen + battery | ✓ on-device **panel** app |
| On-device screen | ✗ (1 LED) | ✗ (4 LEDs) | ✓ 2.4″ color | ✓ (the Flipper One's screen) |
| Web UI | ✓ | ✓ | ✓ (mirrors screen) | ✓ **served by the core itself** |
| Wired uplink/tap | ✗ | ✓ GbE WAN/LAN | USB-C Ethernet | ✓ 2× GbE (role-assignable)² |
| Open source | ✗ (PineAP closed) | ✗ | ✗ | ✓ **BSD-3, clean-room** |

¹ SDR is RX-only and preliminary on the Flipper One; not used yet.
² Wired recon/bridge is **planned (M7), not built.**

## Red-team capabilities

| | Mark VII / Enterprise | Pager | **POMEGRANATE** |
|---|---|---|---|
| Recon / survey | ✓ | ✓ | ✓ (own radiotap + 802.11 parser; AP & station tables) |
| Rogue AP / Karma (SSID pool, beacon response, "impersonate all") | ✓ PineAP | ✓ 8th-gen PineAP | ~ rogue AP (MANA-style, answers probed/broadcast SSIDs); no SSID-pool UI yet |
| Evil twin (PSK) | ✓ | ✓ | ✓ |
| Handshake capture (hashcat 22000) | ✓ | ✓ | ✓ |
| PMKID capture | ~ (CLI/community, not in GUI) | ✓ native | ✓ native |
| Enterprise 802.1X / EAP attack | ✓ MSCHAPv2 hash / GTC cleartext | ? (unconfirmed) | ~ parses EAP-MSCHAPv2 → NetNTLMv1 hash; **live EAP server still to come** |
| Captive / evil portal | ~ community module | ~ via payloads (not a built-in) | ✓ built-in (DNS + portal + DHCP "lands" a client) |
| Deauthentication | ✓ (blocked by MFP/WPA3/DFS) | ✓ (same limits) | ✓ **scope-gated** (same physical MFP/WPA3 limits) |
| WPA3 posture | ✗ not supported | partly | ~ **downgrade/transition detection** (reads RSN/AKM, flags WPA2+WPA3 transition nets); no active SAE downgrade |

## Blue team, discipline, and reporting — where POMEGRANATE diverges by design

| | Mark VII / Enterprise / Pager | **POMEGRANATE** |
|---|---|---|
| **Blue / detection side** | ✗ none (red-only tools) | ✓ **evil-twin/rogue-AP detector (`apwatch`) and deauth-flood detector (`deauthwatch`)** — it detects the very attacks it (and the Pineapple) can run, over the same recon survey |
| **Scope gating** | Allow/Deny filters on PineAP targeting | ✓ **engagement scope** (ssid/bssid/client/net/channel), **deny-wins, fail-closed** — a transmitting module asks the core once and cannot widen it |
| Evidence / reporting | Campaigns + JSON/HTML loot reports; Cloud C2 exfil | ✓ **append-only engagement log** → one **Markdown client report** (authorization + scope on the cover, timeline, captures by hash); same report from the panel's sibling `pomctl report` and the web UI |
| Credential handling | loot files on device | ✓ plaintext stays on-device evidence; only a **username + content hash** reach the API/log/report |
| Firewall isolation | — | ✓ per-role nftables zones (a client/target network can never reach management) |
| Fleet management | ✓ **Hak5 Cloud C2** (mature) | ✗ none |
| Module / plugin ecosystem | ✓ mature (`hak5/pineapple-modules`) | ✗ (built-in modules only) |

## Where the Pineapple is clearly ahead (today)

- **It ships and is proven on real radios.** POMEGRANATE has no hardware validation.
- **Mature module ecosystem + Cloud C2 fleet management** — years of community work.
- **The Pager** already delivers the handheld/standalone/6 GHz/BT/GPS story in a
  polished product; POMEGRANATE is aiming at a similar shape but is far earlier.
- **Turnkey workflow** — campaigns, loot reports, one-click modules; a tester
  doesn't assemble `hostapd`/`hcxtools` by hand.

## Where POMEGRANATE is different by design

- **Newer hardware target.** Wi-Fi **6E / 6 GHz** (MT7921) like the Pager, well past
  the Mark VII/Enterprise's Wi-Fi 5 ceiling; plus 2× GbE and a 5G modem to assign as
  **roles**, not fixed jobs.
- **WPA3-era focus.** The Pineapple is WPA/WPA2-centric and defeated by WPA3 + MFP;
  POMEGRANATE treats WPA3 transition/downgrade and MFP as first-class (detection
  today; the attack surface is the roadmap).
- **Red *and* blue in one tool.** The Pineapples are red-only. POMEGRANATE detects
  rogue APs, evil twins and deauth floods from the same survey — a sibling of
  counter-surveillance work (Rayhunter/VIGIL).
- **Scope, evidence and the report are the spine, not an add-on.** Fail-closed scope
  at the core, an append-only log, and a client report built from it — the shape a
  professional, authorized engagement actually needs.
- **Open and clean-room.** BSD-3, on Linux's own wireless stack
  (nl80211/mac80211/hostapd/wpa_supplicant), no closed firmware.

## Bottom line

The WiFi Pineapple is a **turnkey, proven, red-team rogue-AP platform** — you pay for
integration, workflow, reporting and fleet management, on Wi-Fi 5-era, WPA2-centric
hardware (the Pager excepted, which adds 6 GHz and a handheld form). **POMEGRANATE
aims at the Pager's shape** — handheld, standalone, on-device + web UI — on **newer
Flipper One hardware**, and adds what the Pineapple line does not have: a **blue
detection side**, **fail-closed scope and evidence discipline**, and an **open
clean-room** design. The honest gap is **maturity**: the Pineapples are shipping and
field-proven; POMEGRANATE is early and, for now, only runs in the emulator.

## Sources

Hak5 documentation (documentation.hak5.org) for the WiFi Pineapple, WiFi Pineapple
Enterprise and WiFi Pineapple Pager; independent hardware teardowns (iFixit) and
reseller spec sheets (Lab401); product and press coverage of the Pager's DEF CON
2025 launch. Figures were cross-checked across these because Hak5's shop was
rate-limiting automated access at the time of writing. Treat the few items marked
"unconfirmed" accordingly.
