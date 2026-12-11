# Plan

POMEGRANATE is a Flipper One–native Wi-Fi security platform (red and blue), built from the
ground up against [FlipperOneEmu](https://github.com/KaraZajac/FlipperOneEmu) so it can be
developed with no hardware. Milestones are rough and in order; the earliest ones come first
because everything else is tested on them.

Legend: ☐ not started · ◐ in progress · ☑ done

## M0: Shape and ground rules ☑
- ☑ Repo, README, license (BSD-3), this plan.
- ☑ Architecture note (`docs/ARCHITECTURE.md`): the core service's API, the role model, the
      firewall zones, how a module registers.
- ☑ The engagement model (`docs/ENGAGEMENT.md`): what a scope is (BSSIDs / SSIDs / networks /
      clients, allow and deny), how the log is written, what a report contains.
- ☑ Decide the stack: Python for the core service and glue (matches the emulator's tooling
      and FlipCTL `.fap.py` apps), with Rust left open for hot paths (frame parsing); the
      panel app a FlipCTL app, the web UI served by the core.
- ☑ Decide, per feature, what POMEGRANATE implements itself vs. drives through a standard
      Linux tool (`hostapd`, `wpa_supplicant`, `hcxdumptool`, `mdk4`, `bettercap`): the stack
      is the native foundation; the orchestration, logic and UI are ours.

## M1: The emulator can carry it (in FlipperOneEmu) ☑
The MT7921 model already does station, monitor and SDR modes. POMEGRANATE needs more, and it
landed in FlipperOneEmu (BSD-3, public; bring-up logs 150–153). See `docs/EMULATOR-M1.md`.
- ☑ A shared Wi-Fi air over a socket (`run --wifi-air`, `scripts/wifi_air.py`), so emulated
      Flipper Ones hear each other — the unlock everything below rests on (log 150).
- ☑ Access-point mode: the chip beacons a network (the firmware's offloaded beacon put on the
      air), clients associate through the host, traffic flows (log 152).
- ☑ Frame injection / TX of management frames (deauth, probe/association responses): the
      transmit path tees every frame onto the air, so both the red attacks and the blue
      detectors have something to act on (logs 150–153).
- ☑ Simulated client devices in the airspace: phones and laptops that probe, join open
      networks, carry traffic, drop on deauth and re-handshake — with MAC randomisation and
      no-name probing, named by their WPS element (log 151).
- ☑ Two emulated Flipper Ones share one airspace, so red on one (rogue AP + deauth flood) and
      blue on the other (monitor-mode detection) see each other (log 153).

## M2: The core service (`pomegranated`) ◐
- ☑ Owns the interfaces and assigns roles (uplink / management / audit / target); brings them
      up accordingly. (Increment 1: discovery + classification, the persisted role model, and
      link bring-up; the per-role network config continues below.)
- ☑ Holds the engagement scope; exposes one API (local socket + HTTP); everything is a client.
      (Increments 1–3: the Unix-socket API and `pomctl`; the engagement scope — allow/deny
      over SSID / BSSID / client / network / channel, deny wins, fail-closed, decided at the
      core; and the HTTP transport bound to the management interface only, with a first-run
      token that gates every state-changing call, fail-closed.)
- ☑ Firewall zones per role: rogue-AP clients and target networks can never reach management.
      (Increment 4: nftables zones MGMT/UPLINK/CLIENTS/TARGET from the roles, default-drop,
      CLIENTS→UPLINK NATed for the MITM path, CLIENTS/TARGET→MGMT dropped; owned by the core,
      rebuilt on a role change.)
- ☑ Internet for rogue-AP clients through whichever uplink is up (wired preferred, 5G
      failover) — needed for MITM flows. (Increment 5: IP forwarding while a live uplink
      exists, and a default-route metric per uplink — wired before 5G before Wi-Fi — so the
      preferred live one carries the traffic and the kernel fails over on its own; owned by
      the core, rebuilt on a role change, reported by the `uplink` op.)
- ☑ The engagement log: every action and capture, time- and position-stamped.
      (Increment 2: the append-only, time-stamped log — the engagement opening/close, every
      scope edit, module actions and captures. Increment 3: the position stamp is wired end to
      end — every entry carries the device position, a manual site fix or a **live GNSS** fix
      read off a serial NMEA source. `location.py` parses NMEA 0183 (GGA/RMC, checksum-verified)
      and a background poller caches the latest fix so a log write never blocks on the serial
      line; the source is the 5G modem's GNSS, a `/dev/gnss*` node, or a USB puck
      (`$POMEGRANATE_GNSS_DEV`), with `POMEGRANATE_GNSS` injecting a fix for tests / a bridge.
      Host-tested (`tests/location_unit.py`: the NMEA parser, the cache/staleness, the discovery
      policy). Turning the modem's GNSS on over AT (`+QGPS`) is a one-shot out-of-band step.)

## M3: Recon (feeds red and blue) ☑
- ☑ Monitor-mode survey across 2.4 / 5 / 6 GHz: access points, clients, probe requests, with
      signal and channel; our own parser, Kismet-style. (Increment 1: POMEGRANATE's own
      radiotap + 802.11 parser (`dot11.py`) and the monitor capture (`sniff.py`). Increment 2:
      the recon module — monitor mode on the audit radio and a channel-hopping sweep across the
      bands; 6 GHz is in the parser and the band model, config-gated, with 2.4 and 5 GHz
      exercised on the emulator's air.)
- ☑ The live picture the UIs and every other module read from. (Increment 2: the access-point
      and station tables built by `recon.Picture`, served over the API as `recon`, plus the
      module framework (`module.py`) and lifecycle every later feature follows. The `events`
      push stream comes with the UIs.)

## M4: Red modules ◐
- ☑ Rogue access point (MANA-style: answer broadcast and directed probes), scope-gated.
      (Increment 1: the `rogue-ap` module raises an AP on the audit radio via wpa_supplicant's
      AP mode, scope-gated at the core — `authorize_transmit`, fail-closed, logged — so a
      client associates and a MITM path runs behind it; answers broadcast probes, directed
      Karma/MANA answering is a de-prioritised later refinement. First transmitting module.)
- ☑ Handshake (4-way) and PMKID capture → crackable formats, off-device cracking. (Increment 3:
      the `capture` module listens on the audit radio for the WPA 4-way handshake (ANonce + MIC)
      and the RSN PMKID, writes them in hashcat 22000 format, and stamps each into the log by
      SHA-256; a monitor that hears other stations' unicast (clearing the MT7921's
      DROP_OTHER_UC). Passive; pairs with deauth.)
- ☑ Captive / evil portal (DNS + web) with an internet path behind it. (Increment 4: the
      `portal` module serves a DNS responder that resolves every name to the device and a
      web server that answers the OS captive-portal probes, serves a sign-in page, and
      captures a submitted login — the plaintext to an on-disk evidence file, the username
      and a hash to the engagement log and the API. It rides behind the rogue AP (transmits
      nothing); the internet path behind it is M2's uplink NAT. Increment 5 lands a client on
      it: the `dhcp` module — our own stdlib DHCPv4 server handing leases in the portal's subnet
      with the device as router and DNS, bound to the audit radio (udp/67) — plus the firewall's
      admit of the CLIENTS zone to the portal's HTTP and a prerouting redirect of stray client
      DNS/HTTP to the device, so an associated client is pointed at the portal and out the uplink.
      The whole land now runs **over the air** (FlipperOneEmu's air clients speak IP): a client
      on the medium joins the rogue AP, takes a lease from our DHCP, runs its OS captive-portal
      check, is redirected to our sign-in page, and submits a login the portal captures
      (`tests/land_check.py`: associate → lease → land → capture, the log recording
      `rogue-ap.start → dhcp.lease → portal.capture`).)
- ☑ Deauthentication, scope-gated and logged. (Increment 2: the `deauth` module injects
      deauthentication frames off a monitor interface — a broadcast flood or a frame at one
      client — gated at the core on the BSSID, and the client when named; logged.)
- ☑ Enterprise evil twin (802.1X/EAP): does the client check the server cert; capture the
      identity/hash if it does not. (Increment 6: the credential engine — `eap.py` parses the EAP
      identity and the MSCHAPv2 challenge/response and emits the crackable NetNTLMv1 lines (John
      `$NETNTLM$` + hashcat 5500), the MSCHAPv2 challenge hash checked against RFC 2759's vector; a
      captured response *is* the cert-not-validated finding. The `eviltwin` module (side=red, needs
      audit, transmits) scope-gates the SSID and splits a capture by trust (the crackable line to an
      evidence file; the identity + hash + finding to the log/API). Standing the live 802.1X/EAP
      server needs an authenticator the image lacks (hostapd; wpa_supplicant AP mode cannot be one).
      Increment 8 stands it ourselves: the AP is built **in software on a monitor interface** —
      `apframes.py` builds the beacon / probe-response / auth / association / EAPOL frames
      (host-tested by round-trip through `dot11`), and the AP loop in `eviltwin.py` beacons, takes a
      client through open-system auth and association, and runs 802.1X over EAPOL, driving
      `eap.EapServer`. Proven live on the emulated Flipper One (`tests/eviltwin_check.py`): a
      `--client-eap mschapv2` client that does not validate the server authenticates against the
      twin and leaks a crackable MSCHAPv2, captured by identity + hash (never the plaintext) with
      the cert-not-validated finding, scope-gated and logged. A PEAP/TLS-tunnelled variant — the
      twin terminating the tunnel to capture the inner MSCHAPv2 — is a later refinement.)
- ☑ WPA3 transition-mode downgrade test. (Increment 7: the detailed RSN/AKM analyzer
      (`dot11.rsn_info`) reads the AKM suites and the management-frame-protection bits and labels
      the suite, flagging a BSS that advertises both a PSK AKM and an SAE AKM as `transition` /
      `downgradable`; checked against the exact RSN elements the emulator's WPA2 and WPA3 APs emit.
      Recon's AP records now carry `suite`/`akms`/`mfp`/`transition`, and the `downgrade` op
      (`pomctl downgrade`) reports the downgrade-susceptible networks. The active step — a WPA2 twin
      of a transition SSID + capture — reuses the rogue-AP and capture modules. Detection is now
      proven against a **real transition AP over the air** too: the shared-air medium can beacon a
      WPA2+WPA3 transition network (`wifi_air.py --beacon-security wpa3-transition`), recon hears it
      and the analyzer flags it downgradable (`tests/downgrade_live_check.py`) — the real-AP version
      of the crafted-beacon check.)

## M5: Blue modules ◐
- ◐ Detect rogue / evil-twin access points (duplicate SSID/BSSID, signal and fingerprint
      anomalies), deauth floods, Karma/MANA responders, Pineapple-like behaviour.
      (Increment 1: the evil-twin / rogue-AP detector — `apwatch` (side=blue, owns no radio,
      transmits nothing) runs `apdetect`'s pure heuristics over recon's access-point picture.
      It flags a single SSID advertised with mismatched security — an OPEN twin of a secured
      network (high), a WPA2/WPA3 suite-mismatched twin (high) — and a consistent duplicate
      SSID as context, raising nothing on the emulator's four genuine, distinctly-named
      networks (no false positives; the locally-administered `02:` MAC bit is an attribute,
      not an alarm). It watches the picture, logs each new finding once as an `apwatch.alert`,
      and serves them over the `apwatch` op / `pomctl apwatch`. Increment 2: the live
      two-Flipper red-against-blue catch over the shared airspace — one Flipper raises an OPEN
      twin of a legitimate secured network (`rogue-ap`) while the other hears both over the
      air (`recon`) and catches it (`apwatch`: one high `open-twin`, logged); the one piece it
      needed was emulator-side, a `--beacon-security wpa2` option on FlipperOneEmu's shared-air
      medium so a legitimate secured network can stand on the air to be twinned. Increment 3:
      deauth-flood detection — recon records the deauth/disassoc frames it hears per BSS over a
      window (`recon.DEAUTH_WINDOW`), and `deauthwatch` (blue, no radio) flags a flood as a high
      `deauth-flood`; proven over the air (red floods a BSS with the `deauth` module on one
      Flipper, blue catches it on the other). Increment 4: Karma/MANA-responder detection —
      `manawatch` (blue, no radio) runs `manadetect` over recon's AP picture and flags a device
      beaconing a *pool* of networks (an OUI backing an abnormal number of distinct SSIDs): high
      when the BSSIDs are locally-administered (a software responder), medium for a vendor OUI (a
      large legitimate multi-SSID WLAN can also reach the bar). It pairs with the red `mana`
      pool-beacon below; the two-Flipper catch over the air is `tests/mana_check.py` (red beacons
      the pool, blue's `recon` + `manawatch` catch one high `mana-responder`, logged) — written,
      to run on an unloaded host (a two-device boot needs free CPU; host-verified meanwhile).)
- ◐ Alerts on the device's screen; shares the recon picture with the red side.
      (The shared recon picture both sides read is in place — `Daemon.recon_picture()`, which
      `apwatch` reads without touching the radio — and the detector already keeps an alert
      history; surfacing alerts on the device screen comes with the UIs, M6.)

## M6: The two clients ◐
- ◐ FlipCTL panel app: start/stop, the live picture, captures and alerts, on the screen.
      (Increment 1: the on-device panel — a FlipCTL app (`apps/panel.fap.py`) that reads the
      core over its Unix socket and shows the engagement, recon's picture, the running modules,
      and the blue detectors' threats worst-first, on the screen. A reader: it transmits nothing
      and changes nothing. The view (`overview_rows`, pure) and the socket `Client` are
      host-tested (`tests/panel_unit.py`); the thin flipctl rendering runs on the device under
      FlipCTL's Python Runtime (fetched from the catalogue, so the on-device render is not in the
      hermetic suite). Increment 2: view navigation — Home / Access points / Stations screens on
      the soft keys (ap_rows/station_rows host-tested; one Detail whose rows switch on a view
      state, since several views + show() drew blank), confirmed rendering and navigating on the
      device. Increment 3: a Modules screen that starts/stops a module from the panel
      (toggle_module -> module.start/stop over the trusted Unix socket; the core's transmit gate
      still decides), confirmed on-device. Increment 4: the Captures screen (handshakes/PMKIDs,
      portal logins, EAP creds via the capture/portal/eviltwin ops — by hash, never plaintext),
      and the nav became a cycle (Next steps through the five screens) to fit it; confirmed
      on-device incl. a staged portal login shown as `login alice`. **M6 panel bullet 1 is now
      functionally complete** (overview + recon drill-downs + start/stop + captures). Web UI
      (bullet 2) and report generation (bullet 3) followed, completing M6's clients.)
- ☑ Web UI served by the core: the deep work (scope editing, portal design, captures, report).
      (Increment 1: the read-only dashboard — a single self-contained page
      (`pomegranate/webui.html`, no external resources) that the core serves from
      `GET /` on its management-only HTTP transport, and that is a browser client of
      `POST /api` exactly as the panel is a socket client. It polls the open (no-token)
      ops and lays out the status cards (engagement / recon / uplink / firewall), the
      blue detectors' threats worst-first, the modules with side/air/state, recon's full
      AP and station tables (with the WPA2/WPA3 `downgrade` badge), and the captures by
      hash. Air-sourced strings are rendered as text, never markup. Host-tested end to
      end over a loopback core (`tests/webui_unit.py`) — plain HTTP, no emulator — and
      the rendering confirmed in a headless browser against a seeded picture. Start/stop,
      scope editing, portal design and the report follow. See [docs/WEBUI.md](docs/WEBUI.md).
      Increment 2: start/stop a module from the browser -- the first token-gated write. A
      per-tab unlock (the first-run token from `pomctl token`, held in `sessionStorage`, sent
      as `Authorization: Bearer`, verified against the gated `token` op, never written into
      the page), Start/Stop buttons on each module row calling `module.start`/`module.stop`
      with the token, and a toast with the result or the core's refusal (the transmit gate
      still decides). Host-tested (the gated write round-trips over HTTP, refused without the
      token; plus a static check that every element the script looks up exists), and the
      unlock -> verify -> start -> flip -> toast flow confirmed in a headless browser over the
      DevTools Protocol. The editors reuse this unlock. Increment 3: scope
      editing -- view and edit the engagement's allow/deny lists (ssid / bssid /
      client / net / channel), the gate the attack modules obey. The scope
      arrives in the `engagement` reply the page already polls, so it is shown
      with no token; adding and removing entries go through the gated
      `scope.add` / `scope.remove`, reusing the increment-2 unlock, with a
      kind-aware entry hint and a fail-closed note when the allow-list is empty.
      Host-tested (the gated scope write round-trips over HTTP and the open read
      path + `scope.check` reflect it) and the add/remove flow confirmed in a
      headless browser. Portal design and the report follow. Increment 4: portal
      design -- edit the sign-in page the captive/evil portal serves. Its title
      and message (the only parts `portal.configure` templates; `portal.py` now
      also reports the message in its status) are editable with a LIVE PREVIEW of
      the served page beside the form, saved through the gated `module.configure`;
      the core keeps configure to a stopped portal, so Save is disabled while it
      runs. Same static-markup discipline as the scope add row (inputs populated
      once, not per poll; Revert re-reads). Host-tested (module.configure is
      token-gated over HTTP and the open `portal` op reflects the saved
      title/message) and the edit->preview->save flow confirmed in a headless
      browser. Increment 5: report generation (bullet 3) -- the client deliverable,
      built BY THE CORE from the log, not the browser. A pure `pomegranate/report.py`
      (engagement + log + captures in; a structured report + a Markdown rendering
      out -- the authorization + scope on the cover, a timeline from the log, a
      summary, and the captures by content hash) behind a new OPEN op
      `engagement.report`. The web UI's Report section fetches it on demand, shows
      the Markdown, and downloads it as a real `.md` (or copies it); `bin/pomctl
      report` prints the same document, so every client emits an identical report.
      Host-tested: tests/report_unit.py (the pure builder -- cover/scope/summary/
      timeline/capture-mapping/hash-shortening/Markdown-escaping/empty case) +
      webui_unit (the open op over HTTP builds the report from the log). The
      generate -> preview -> download-a-real-file flow confirmed in a headless
      browser. **The web UI (M6 bullet 2) is complete.**)
- ☑ Report generation from the engagement log (core `report.py` + the open
      `engagement.report` op; the web UI downloads it, `pomctl report` prints it).

## M7: The wired side ☑
- ☑ Two-port inline bridge (a device and its wall port), for 802.1X / NAC-bypass testing.
      (`bridge.py`, the red wired module: a transparent two-port bridge placed between a victim
      and its wall port. The victim's 802.1X crosses it (the bridge forwards the EAPOL group
      address) and the switch sees only the victim, so the operator rides the authenticated
      segment. Scope-gated like every transmitting module — the core authorises the target
      network before the bridge is built (fail-closed, logged). It takes its two ports by
      config (`module configure inline-bridge --wall end0 --victim end1 --net 10.0.0.0/24`),
      has no address of its own, learns the victim's MAC, and reports over the open `bridge` op
      (`pomctl bridge`). Host-tested (`tests/bridge_unit.py`, 8: the `ip` plan/teardown, the FDB
      parse, and that start refuses before touching `ip` — no ports, same port, no net, no
      engagement, out of scope) and on the device (`tests/bridge_check.py`, 6: `run --net --lan`,
      the gate refuses an out-of-scope net, an in-scope start raises the bridge with both ports
      enslaved and EAPOL forwarded, a frame on the victim side is learnt as the victim's MAC,
      stop tears it down). The live bypass against a real NAC and the piggyback injection are
      beyond the emulator (no 802.1X switch) — flagged, not faked. See [docs/WIRED.md](docs/WIRED.md).)
- ☑ Wired recon: LLDP / CDP, DHCP, VLAN discovery, reachability.
      (Increment 1: the parser — `pomegranate/wired.py`, the wired analogue of `dot11.py`. A
      pure, defensive reader of the frames a switch and its neighbours put on the wire: Ethernet
      and 802.1Q (peeling C-TAG and stacked S-TAG, and recognising an 802.3 length field); LLDP
      (chassis / port ids, system name and description, capabilities, management addresses, and
      the 802.1 port VLAN id and VLAN names); and CDP (device, port, platform, software, native
      VLAN, VTP domain, addresses, through LLC/SNAP). `neighbour()` folds an LLDP or CDP frame
      into one uniform view. DHCP on the wire is read by the existing `dhcp` codec. A short or
      malformed frame fails closed. Host-tested with synthetic frames (`tests/wired_unit.py`, 14
      checks). See [docs/WIRED.md](docs/WIRED.md).
      Increment 2: the wired-recon module — `wiredrecon.py`, the wired sibling of `recon`
      (side both, needs a `target` wired port, transmits nothing). It captures on that port
      (an `AF_PACKET` raw socket) and keeps a live picture: the LLDP/CDP neighbours (device,
      port, platform, native VLAN, management addresses) and the VLANs seen (an 802.1Q tag, or
      a switch's native VLAN). Served as the open `wired` op (`pomctl wired`). The picture is
      pure, so it is host-tested (`tests/wiredrecon_unit.py`, 10 checks); on the emulator it is
      driven end to end — the second Ethernet port wired to a stream socket (`run --lan`), LLDP
      and CDP injected as a switch would, the module catching them (`tests/wired_check.py`).
      Increment 3: DHCP on the wire and a host inventory folded into the picture. `wired.py`
      gains a pure IPv4/UDP peel and `dhcp_on_wire` (an offer or ack reveals the segment's
      addressing — offered address, mask, gateway, DNS, domain, lease, server — read with the
      existing `dhcp` codec's option format, no module import) and `host_of` (the source MAC and
      IP of an IPv4 or ARP frame). The module's picture now also carries the learnt `network` and
      a `hosts` inventory (the segment's IP hosts, passive — it transmits nothing); both ride on
      the `wired` op and `pomctl wired`. Host-tested (`tests/wiredrecon_unit.py` now 13) and on
      the device (`tests/wired_check.py` now 7: a DHCP offer and an IP host injected on the wire,
      the network and host captured). Active reachability (an ARP/ping sweep) is a scope-gated
      transmitting follow-up, not part of the listen-only recon. This completes the wired-recon
      bullet; the two-port inline bridge below is what is left of M7.)

## M8: Packaging ☑
- ☑ Ship as a FlipCTL app; if the catalogue will not carry offensive tooling, our own channel.
      (Increment 3: the panel is a FlipCTL `.fap.py` (M6); distribution is the catalogue — an
      `apps.toml` index, FlipCTL's own format (`flipperdevices/flipctl-apps`). `packaging/
      build-channel.py` assembles **our own channel** into `dist/channel/`: the panel app plus a
      generated `apps.toml` pointing at it with its SHA-256 and size, for when the official
      catalogue will not carry offensive tooling. Host the directory, point the App Manager at
      the `apps.toml`, or fetch the app directly. Host-tested (`tests/channel_unit.py`: the
      `apps.toml` is valid FlipCTL format with the hash and size matching the app bytes) and on
      the emulated device (`tests/channel_check.py`: the panel installs from our served channel,
      integrity verified, a tampered hash refused). And consuming our `apps.toml` **as a
      catalogue** is now proven end to end too (`tests/channel_catalogue_check.py`): FlipCTL's
      `fo_app.py catalogue POMEGRANATE <our url>` reads our channel, resolves the app beside it,
      pulls the Python Runtime from FlipCTL's own catalogue, and installs the panel — the
      operator's `app install NAME --catalogue URL|PATH` flow. See
      [docs/PACKAGING.md](docs/PACKAGING.md).)
- ☑ Install / first run: accept authorization terms, set the engagement.
      (Increment 1: the installer and the service. `packaging/install.sh` lays the core
      package, the `pomegranated` / `pomctl` launchers and a systemd unit onto a Flipper One
      (`/opt/pomegranate`, `/usr/local/bin`, `/etc/systemd/system`), creates the state and
      runtime directories, and `systemctl enable --now`s the service; it is idempotent (so it
      upgrades in place), uninstalls cleanly while keeping the engagement state, and has a
      `DESTDIR` staging mode that touches nothing live. The core runs as root — it owns the
      interfaces, the nftables zones and the radios. Host-tested (`tests/install_unit.py` —
      the staged tree, the generated launchers/unit, the package running, a custom `BINDIR`,
      idempotency, uninstall-keeps-state) and on the emulated device (`tests/install_check.py`
      — the installed service starts, answers on the socket, survives a restart, uninstalls).
      See [docs/PACKAGING.md](docs/PACKAGING.md).
      Increment 2: first run. `pomctl setup` shows the authorization terms, the operator
      accepts them explicitly, and in one step it opens a scoped engagement (name / operator /
      client / authorization, `--allow` / `--deny` seeds) and records the **affirmation** —
      operator, terms version, a hash of the terms, timestamped — to the engagement log as
      `engagement.affirmed` and onto the report cover (`pomctl terms` shows the terms,
      `pomctl affirm` affirms an already-open engagement). Recorded, not a gate: it is
      evidence ([ENGAGEMENT.md](docs/ENGAGEMENT.md)); transmitting still turns on the
      authorization reference and a non-empty allow-scope, decided at the core
      (`pomegranate/authorization.py`, the gated `engagement.setup` / `engagement.affirm` ops
      and the open `engagement.terms`). Host-tested (`tests/setup_unit.py`, 13 checks, on a
      loopback daemon) and on the emulated device (`tests/setup_check.py`). This completes the
      install-and-first-run bullet; the FlipCTL-app distribution below is what is left of M8.)

## Parity with the WiFi Pineapple ◐
Closing the feature gaps against Hak5's line (see [docs/COMPARISON.md](docs/COMPARISON.md)),
in a sensible order; the big/fuzzy ones get lightweight slices.
- ☑ Geotag the evidence trail (`location.py`): a manual site fix or modem GNSS; the log and the report cover carry the position.
- ☑ WiGLE CSV export of the recon survey (`wigle.py`): the open `wigle` op, `pomctl wigle`, and a web-UI download.
- ☑ Report delivery: the gated `engagement.deliver` POSTs the report to a collector URL (`pomctl deliver`, a web-UI button).
- ☑ Campaigns (`campaign.py`): templated automated runs (recon / blue-watch / assess) that drive the modules, dwell, then report/deliver; the open `campaigns` op + gated `campaign.start`/`stop`, `pomctl campaign-*`, and a web-UI control.
- ☑ The live enterprise (802.1X/EAP) rogue AP. POMEGRANATE stands the WPA2-Enterprise AP itself, in software on a monitor interface — `apframes.py` builds the frames, the AP loop in `eviltwin.py` takes a client through association and runs 802.1X over EAPOL, and `eap.EapServer` drives the MSCHAPv2 exchange. Proven live on the emulator (`tests/eviltwin_check.py`): a `--client-eap mschapv2` client that does not validate the server authenticates against the twin and leaks a crackable MSCHAPv2, captured by identity + hash. A PEAP/TLS-tunnelled variant (terminating the tunnel to capture the inner MSCHAPv2) is a later refinement.
- ☑ PineAP SSID pool. The probe-pool intelligence (`pool.py`: which SSIDs clients probe for, ranked by distinct clients) via the open `pool` op + `pomctl pool`. Beaconing the whole pool is now the `mana` module (side=red, needs audit, transmits): a software AP on a monitor interface (`apframes`) that beacons many SSIDs at once — from the pool or an operator list — each from its own locally-administered BSSID under one base OUI (`bssid_for`), answers directed probes and takes clients through association. Scope-gated at the core **per SSID** (`authorize_transmit`), so only the in-scope names are beaconed — "impersonate all" bounded to the engagement, fail-closed. Open `mana` op + `pomctl mana`; host-tested (`tests/mana_unit.py`: the per-SSID gate, selection, `bssid_for`). Its blue pair is `manawatch` (M5 increment 4). The two-Flipper over-the-air catch is `tests/mana_check.py` — red beacons the pool, the named-probing client (FlipperOneEmu's `--client-probe`) lands on the name it wanted, blue catches the responder — written and logically traced, to be run on an unloaded host (two concurrent device boots need free CPU). Modern clients mostly probe with no name, so the live pool is thin and classic Karma is largely dead — this is the scoped, honest version.
- ☑ Fleet / remote management (`c2.py`): a bounded self-hosted C2 agent — beacon status, run only campaign/payload/report/stop tasks (each still through the gates); the open `c2` op + gated `c2.enroll`/`unenroll`, `pomctl c2*`. See [docs/FLEET.md](docs/FLEET.md).
- ☑ A plugin / module ecosystem (`plugins.py`): drop a `Module` in `<state-dir>/plugins/` and the core loads it at startup like a built-in; the open `plugins` op, `pomctl plugins`, tolerant `module.build`. See [docs/PLUGINS.md](docs/PLUGINS.md).
- ☑ On-device payloads / scripting (`payload.py`): operator-authored op-sequence scripts run through the gated API (WAIT, int/float/bool coercion); the open `payloads` op + gated `payload.run`/`stop`, `pomctl payload-*`. See [docs/PAYLOADS.md](docs/PAYLOADS.md).
- ☑ Bluetooth recon (`ble.py` + the `blescan` module): the BLE advertising parser, the device table, and now a **live HCI LE scan** (`btsniff.py` — a raw HCI socket, the controller brought up, an LE scan turned on, each advertising report fed to the table). The open `ble` op + `pomctl ble`. Proven on the emulator's shared BLE air (`run --bt-air` + `bt_air.py`'s scene) in `tests/ble_check.py`: the scan captures the advertisers — an Apple device, a named one, a service. BT *attacks* (spoofing, spam) remain a later red step.

## Not now
- The SDR module and Bluetooth as further audit sources (keep the module API open to them).
- Anything needing hardware we cannot emulate yet.
