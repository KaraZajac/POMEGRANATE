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

### Increment 2 — deauthentication

Deauthentication knocks clients off an access point — a broadcast flood that
clears a whole BSS, or a frame aimed at one client. It is how a client is moved
onto a rogue AP, and how a handshake is shaken loose for the capture module.

- **The module** (`pomegranate/deauth.py`): `side: red`, needs an `audit` radio,
  `transmits: true`. `configure` takes the target `bssid`, an optional `client`
  (else a broadcast flood), the `channel`, and the flood's `count` and
  `interval`. `start` passes the BSSID — and the client, if one is named —
  through the core's transmit gate, then injects the frames off a monitor
  interface; `stop` ends it, and a bounded flood ends itself. Each frame spoofs
  the AP: the source and BSSID are the target, the receiver is the client or
  broadcast. `status` reports the frames sent.
- Raw injection off its own monitor vif (radio.py) — the same path recon
  captures on.

### Increment 3 — handshake and PMKID capture

The evidence engine: it listens for the WPA 4-way handshake and the RSN PMKID and
writes them in hashcat's **22000** format for off-device cracking — the device
never cracks. It transmits nothing; pair it with deauth to shake a handshake
loose.

- **The module** (`pomegranate/capture.py`): `side: red`, needs an `audit`
  radio, `transmits: false`. `configure` sets the channel to dwell on; `start`
  monitors it and feeds every frame to a collector. A **PMKID** comes from a
  single message 1 (the RSN PMKID KDE — no client need finish associating); a
  **handshake** is message 1's ANonce paired with message 2's MIC. Each capture
  is appended to a `.22000` file under the state directory and stamped into the
  engagement log by the **SHA-256** of its line. The EAPOL parser and the 22000
  formatting are pure and exhaustively unit-tested, apart from the radio.
- **Hearing other stations** (`radio.py`): a plain MT7921 monitor drops unicast
  between other stations (the RX filter's `DROP_OTHER_UC` bit), so it hears
  beacons but not a handshake between two other devices. `monitor_up` now clears
  it — via mt76's register debugfs, as FlipCTL's monitor claim does — so capture
  (and recon's station table) see unicast.

### Increment 4 — the captive / evil portal

The portal is what stands in front of a client once the rogue AP has it: it
answers DNS and HTTP so the client's own operating system opens the "sign in to
the network" sheet, and it serves a page that captures what the client submits.
It is the payload of the man-in-the-middle flow. It puts **nothing on the air**
— it rides behind the rogue AP, which is the transmitting, gated module — so
`transmits` is false; but it is an engagement action, logged, and its captures
are kept as evidence.

- **The module** (`pomegranate/portal.py`): `side: red`, needs an `audit` radio,
  `transmits: false`. `configure` takes the portal `address` (its gateway IP on
  the AP interface), the page `title` and `message`, a `template` (see below),
  and whether to run `dns`.
- **The template library** is a set of generic, clean-room sign-in pages the
  portal can serve, selected by `configure --template`: `signin` (username +
  password, the default), `email` (email + password), `voucher` (room + access
  code), `update` (an "update required" admin login), and `terms` (name + email +
  an agree checkbox). All post their fields to the same `/submit` and are
  captured the same way; they differ only in framing and which fields they ask
  for. None impersonate a real brand — no third-party names, logos or styling.
  `status` reports the current `template` and the available library; the web UI
  offers them as a dropdown with a live preview.
  `start` puts the address on the audit interface and raises two servers on it: a
  **DNS** responder that answers every A query with the portal's own IP
  (resolve-all, the captive technique; AAAA gets NODATA, so the client falls to
  IPv4), and an **HTTP** server that serves the sign-in page at `/`, redirects
  every other path to the portal (so an OS captive-probe URL — Apple, Android's
  `/generate_204`, Microsoft — triggers the "sign in" sheet), and captures a
  `POST /submit`. `stop` takes the address and the servers down. The DNS
  responder and the page are pure and unit-tested; DNS binding is best-effort — a
  resolver already on `:53` does not sink the web portal.
- **The capture** is split by trust: the full form (the plaintext password
  included) goes only to `<state>/captures/portal.jsonl`, the evidence file; the
  username and a SHA-256 of `user:pass` go to the engagement log and the
  read-only `portal` API — never the plaintext. The operator reads the credential
  from the device's own evidence file, not from a log that is quoted into a
  report.
- **Addressing** (`radio.py`): `address_add` / `address_del` put the portal's
  gateway address on the interface (the one place that drives `ip`).

### Increment 5 — landing a client (DHCP + the captive firewall)

The portal, the rogue AP and the uplink were separate pieces; this increment is
the plumbing that makes an associated client actually *land* on the portal and
route out — a continuous man-in-the-middle. Three parts:

- **The DHCP server** (`pomegranate/dhcp.py`): `side: red`, needs an `audit`
  radio, `transmits: false`. A rogue AP's client has no address until something
  answers its DHCP; the image has no dnsmasq and POMEGRANATE is stdlib-only, so
  this is our own small DHCPv4 server. `configure` takes the gateway `address`
  (the device's IP on the client subnet), the `pool-start`/`pool-end`, the `dns`
  to hand out (default: the gateway, so lookups go to the portal's resolver) and
  the `lease` time. `start` puts the gateway address on the audit interface
  (idempotent — the portal may share it) and binds a UDP server to `udp/67` on
  that interface only (`SO_BINDTODEVICE`), so it never answers DHCP on the uplink
  or management. It hands a client an address in the pool with the device as its
  router and DNS. The packet codec and the lease pool are pure and unit-tested; a
  full `DISCOVER → OFFER → REQUEST → ACK` runs over loopback with no radio.
- **The captive firewall** (`firewall.py`): the `CLIENTS` zone is admitted to the
  device's own captive services — DHCP and DNS (udp 53/67, tcp 53) and now the
  portal's web server (tcp 80) — so an associated client reaches the portal on
  the device, but still never management. A **prerouting redirect** bends a
  client's stray `:53` and `:80` to the device even if it ignores the handed-out
  resolver and gateway; HTTPS is left to forward out (no certificate to terminate
  it). This is static `CLIENTS`-zone policy, rebuilt atomically with the rest.
- **The internet path** behind it is M2's `CLIENTS → UPLINK` accept + NAT and IP
  forwarding, already there.

So the loop is now continuous: the rogue AP associates a client, `dhcp` gives it
an address pointed at the device, the firewall admits it to the portal and
redirects its stray traffic there, the portal harvests, and the uplink NAT
carries the rest out. The emulator's built-in Wi-Fi clients associate but speak
no IP (no DHCP) — an IP-speaking client is FlipperOneEmu work (extend
`wifi_air.py`'s client, or run a second Flipper as a station) — so the lease is
verified on the device against the real server over loopback, and the firewall
is verified by the real `nft`.

### Increment 6 — the enterprise evil twin (the credential engine)

Enterprise Wi-Fi (WPA-Enterprise, 802.1X) authenticates a client against a server
over EAP — commonly PEAP-MSCHAPv2, a TLS tunnel the server opens with a
certificate, MSCHAPv2 inside it — not a pre-shared key. An enterprise *evil twin*
stands the target SSID with its own EAP server: a client that does not validate
the server certificate completes MSCHAPv2 against the twin and leaks a crackable
challenge/response and its identity; a client that validates the certificate
refuses and leaks nothing. So **a captured response is itself the finding that
the client's certificate validation is off** — the question this module exists to
answer.

- **The engine** (`pomegranate/eap.py`, pure): it parses the EAP frames (the
  identity, and the MSCHAPv2 challenge/response), computes the MSCHAPv2 challenge
  hash (RFC 2759 §8, checked against that RFC's own test vector), and turns an
  MSCHAPv2 response into the crackable **NetNTLMv1** artifacts — a John
  `$NETNTLM$` line and a hashcat `-m 5500` line, as asleap / hostapd-wpe do. The
  `EapCollector`, seeded with the server's AuthenticatorChallenge, reads the
  exchange and records a capture (de-duplicated by content hash), marking it
  `validated_cert: false`.
- **The module** (`pomegranate/eviltwin.py`): `side: red`, needs an `audit`
  radio, `transmits: true`. It beacons the impersonated SSID, so `start` is
  scope-gated at the core like the rogue AP — the SSID must be authorized before
  any radio work. A capture is **split by trust**: the crackable line to
  `<state>/captures/eviltwin.jtr` (the evidence file), and only the identity, a
  hash and the finding to the engagement log and the `eviltwin` API.
- **The server engine, and the AP stood in software (increment 8).**
  `eap.EapServer` is the full server state machine — Request/Identity → MSCHAPv2
  Challenge with its own AuthenticatorChallenge → record the credential →
  EAP-Success. The image carries no authenticator (hostapd with an EAP server;
  `wpa_supplicant`'s AP mode cannot be one), so POMEGRANATE stands the AP **in
  software on a monitor interface**: `apframes.py` builds the beacon, the
  probe / authentication / association responses and the EAPOL data frames (a
  WPA2-Enterprise RSN, host-tested by round-trip through `dot11`), and the AP
  loop in `eviltwin.py` beacons the SSID, takes a client through open-system
  authentication and association, runs 802.1X over EAPOL and drives the server,
  capturing the MSCHAPv2. Proven live on the emulated Flipper One
  (`tests/eviltwin_check.py`): a client doing EAP-MSCHAPv2 without validating the
  server authenticates against the twin and its credential is captured — the
  identity and a hash (never the plaintext), `validated_cert: false`, scope-gated
  and logged. A PEAP/TLS-tunnelled client — the twin terminating the tunnel to
  read the inner MSCHAPv2 — is a later refinement.

### Increment 7 — the WPA3 transition-mode downgrade test

WPA3-Personal replaces WPA2's crackable 4-way handshake with SAE, which resists
offline dictionary attack. But an AP in **transition mode** (WPA2/WPA3 mixed)
advertises *both* a PSK AKM and an SAE AKM in one BSS so legacy clients can still
join — and that is a downgrade path: an attacker stands a WPA2-only twin of the
same SSID, a WPA3-capable client associates over WPA2, and its 4-way handshake
is captured and cracked as usual. So the test is: **which networks are in
transition mode (downgrade-susceptible), and which are hardened (SAE-only, with
management-frame protection required)?**

- **The analyzer** (`pomegranate/dot11.py`, pure): `rsn_info` reads an RSN
  element in full — the AKM suites (PSK / SAE / 802.1X / OWE and their FT and
  SHA variants), and the RSN capabilities' management-frame-protection bits
  (capable / required). It labels the suite (`wpa2`, `wpa3-sae`,
  `wpa3-transition`, `owe`, `wpa2-enterprise`, …) and sets `transition` /
  `downgradable` when a BSS carries both a PSK and an SAE AKM. It is checked
  against the exact RSN elements the emulator's WPA2 and WPA3 APs emit, plus a
  crafted transition element.
- **Recon carries it**: each access-point record now carries `suite`, `akms`,
  `mfp` and `transition`, so the picture the UIs and the other modules read shows
  the precise security, not just `wpa2`/`wpa3`.
- **The finding** (`downgrade` op): it reads recon's picture and reports the
  access points in transition mode — the downgrade-susceptible targets — as
  `pomctl downgrade`. The active step is to point the rogue AP at a transition
  SSID with `security=wpa2` and run `capture`, which the existing modules already
  do; driving a real WPA3 client down needs an SAE-speaking emulated client
  (FlipperOneEmu work), so the finding is what this increment delivers and
  verifies, on the host and on the device.

### Increment 8 — the data wall (a landed client's cleartext)

Once a client associates to the rogue AP and is NAT'd out, its traffic crosses
the AP interface as plain Ethernet. The **data wall** listens there
(receive-only — it transmits nothing) and surfaces the cleartext a client leaks
just by browsing. It is the Wi-Fi Pineapple's marquee view, clean-room on
POMEGRANATE's own parsers.

- **What it reads** (`pomegranate/datawall.py`, pure and bounds-checked): a
  captured frame goes L2 (`wired.parse_ethernet`) → IPv4 (`parse_ipv4`) →
  TCP/UDP (`parse_tcp` / `parse_udp`) → the application layer. It reports three
  things a client leaks in the clear: **DNS** queries (the domains it looks up,
  via `portal.dns_question`), the **TLS ClientHello SNI** (so an HTTPS
  destination shows up by hostname even though the body is encrypted), and plain
  **HTTP** requests — the full URL, the method, the `User-Agent`, the `Referer`,
  whether a `Cookie` or `Authorization` header rode along, and the first bytes of
  a POST body. Every parser yields `None` on a short or malformed packet rather
  than raising; `observe()` is the one pure entry point that turns a frame into a
  normalized observation.
- **The trust split** mirrors the portal's: the full record — the cookie value
  and the POST-body preview included — goes only to the on-disk evidence file
  (`<state>/captures/datawall.jsonl`); the live API (`datawall` op, open/read)
  and the engagement log see a *redacted* summary where a cookie or an
  `Authorization` header is reduced to a present-or-not flag and a body to its
  length, never their contents. The operator reads the plaintext from the
  device's own evidence file.
- **The module** (`datawall`): `side: red`, needs an `audit` radio (it watches
  the interface the rogue AP / portal runs on), `transmits: false`. `start`
  binds an `AF_PACKET` socket and a reader thread; `pomctl datawall` prints the
  running counts (by kind and by client) and the recent observations. Being
  receive-only, it is not behind the transmit gate — like handshake capture, it
  records what already crosses an interface an authorized engagement brought up.
- **A pcap export** rides the same socket: `configure datawall --pcap on` tees
  every raw frame to `<state>/captures/datawall.pcap` (classic libpcap, Ethernet
  link type) for the operator to open in Wireshark/tcpdump — the full client
  zone, not just the cleartext the wall parses. The writer (`pomegranate/pcap.py`)
  is a pure, byte-exact libpcap encoder.

### Increment 9 — active client recon (a scoped TCP connect scan)

The data wall watches a client passively; this is the active counterpart — what
does a landed client *expose*? The **client scanner** does the nmap-style sweep
with the standard library: a TCP connect to a focused set of common ports (ssh,
smb, http, rdp, vnc, …) per client, and the ports that answer are the finding.

- **It transmits**, so it is behind the gate. Unlike the data wall this module
  sends packets *to* a client, so every target passes the core's one transmit
  chokepoint (`authorize_transmit("net", ip)`) before a single socket opens:
  there must be an active engagement that may transmit, and the target IP must be
  in scope (a `net` rule covering the client subnet). A target the scope refuses
  is recorded `refused` and never scanned; a scanned target's open ports go to
  the engagement log and the evidence file (`<state>/captures/clientscan.jsonl`).
- **The scan** (`pomegranate/clientscan.py`): `scan_host(ip, ports)` is a pure,
  loopback-testable connect sweep; the module wraps it in a worker thread so the
  API stays live while a sweep runs, and defaults its targets to the DHCP module's
  current leases (the landed clients) when the operator names none. `side: red`,
  `transmits: true`. Drive it with `pomctl module configure clientscan --targets
  10.42.0.50,10.42.0.51 --ports 22,80,443` then `module start clientscan`;
  `pomctl clientscan` prints each client's open ports (by service name).

### Increment 10 — the signal tracker (locate a device by its RSSI)

The last piece of client recon is physical: *where* is a device? The **signal
tracker** sits on one target's channel and watches how loud it is — every frame
the target sends or receives carries the receiver's RSSI, and the trend of that
number is a direction. Rising (less negative) is warmer, you are getting closer;
falling is colder. It is the hunt-the-rogue-AP / find-the-device view, and the
same move whether you are red (locate a client) or blue (locate a rogue AP), so
the module is `side: both`, `transmits: false` (purely passive).

- **The maths is pure** (`pomegranate/tracker.py`): `involves` / `observe_signal`
  pick the target's frames and their RSSI out of the monitor stream, and the
  tracker keeps a rolling history, an EWMA-smoothed value, the min/max, a 0–100
  strength and a warmer/colder `trend`. The monitor socket and reader thread wrap
  them exactly as in `capture` / `recon`; the target's channel is given with
  `--channel` or learned from recon's picture.
- **Drive it**: `pomctl module configure tracker --target AA:BB:CC:11:22:33
  --channel 36`, `module start tracker`, then `pomctl tracker` — a live RSSI
  readout with a strength bar and whether the target is getting closer.

### Increment 11 — the MANA pool-beacon (Karma)

PineAP's headline move is to raise not one network but *every* network the
devices nearby are asking for, so a client probing for a remembered SSID finds
it and associates. The **`mana`** module does that: a software access point on a
monitor interface (the same `apframes` the enterprise twin uses) that beacons
many SSIDs at once — drawn from recon's probe / SSID pool (`pool.py`) or an
operator list — answers directed probes, and takes a client through association,
so it lands exactly as it does behind the rogue AP.

- **Scope-gated per SSID.** It transmits, so it passes the core's one chokepoint
  — and once *per name*: `start` asks `authorize_transmit("ssid", s)` for each
  candidate and beacons only the in-scope ones (the rest are reported `refused`).
  "Impersonate all" is bounded to the engagement's scope, fail-closed — the
  scoped, honest version of Karma. Each authorized SSID is logged as a
  `transmit.authorized`.
- **One device, many names.** Each SSID is beaconed from its own
  locally-administered BSSID under one base OUI (`bssid_for`, deterministic), so
  the set reads as a single device wearing many names — which is exactly the tell
  the blue `manawatch` detector catches ([BLUE.md](BLUE.md)).
- **The reality.** Modern clients mostly probe with no name and random MACs, so
  the live pool is thin and classic Karma is largely dead; `mana` is strongest
  against a legacy or misconfigured device that still reveals a preferred network.
- **Drive it**: `pomctl module configure mana --channel 6 --ssids
  Home,Cafe,Airport` (or omit `--ssids` to beacon recon's pool), `module start
  mana`, then `pomctl mana` — the SSIDs beaconed (each with its BSSID), the
  clients that have associated, and any names the scope refused.

## Running it

```
bin/pomctl set-role wlan0 audit
bin/pomctl engagement-open --name "Acme audit" --operator you --client Acme --authz SOW-7
bin/pomctl scope-add allow ssid "Acme-Guest"       # the SSID the rogue AP will raise
bin/pomctl module configure rogue-ap --ssid Acme-Guest --channel 6
bin/pomctl module start rogue-ap                   # refused unless in scope + may transmit
bin/pomctl module status rogue-ap                  # the SSID, and the clients that joined
bin/pomctl module stop rogue-ap

# deauthentication (scope-gated on the BSSID)
bin/pomctl scope-add allow bssid 02:00:00:50:4f:4d
bin/pomctl module configure deauth --bssid 02:00:00:50:4f:4d --channel 6 --count 64
bin/pomctl module start deauth                     # a bounded flood; --client MAC to target one

# handshake / PMKID capture (pair with deauth to force a re-handshake)
bin/pomctl module configure capture --channel 6
bin/pomctl module start capture
bin/pomctl capture                                 # the handshakes and PMKIDs, in 22000 format

# captive / evil portal (behind the rogue AP: DNS resolves all to the device)
bin/pomctl module configure portal --address 10.42.0.1/24 --title "Airport Wi-Fi"
bin/pomctl module configure portal --template voucher --title "Guest Wi-Fi"  # pick a lure template
bin/pomctl module start portal                     # the sign-in page harvests credentials
bin/pomctl portal                                  # the captures: username + hash (plaintext in the evidence file)

# the data wall — a landed client's cleartext (DNS / HTTP / TLS SNI), receive-only
bin/pomctl module start datawall                   # watches the AP interface
bin/pomctl datawall                                # domains, URLs, HTTPS hosts; cookie/body only in the evidence file

# active client recon — a scoped TCP connect scan of landed clients (transmits)
bin/pomctl module configure clientscan --targets 10.42.0.100,10.42.0.101 --ports 22,80,443,445,3389
bin/pomctl module start clientscan                 # each target must be in scope (a net rule)
bin/pomctl clientscan                              # each client's open ports, by service

# signal tracker — a target's RSSI over time, to walk it down (passive)
bin/pomctl module configure tracker --target AA:BB:CC:11:22:33 --channel 36
bin/pomctl module start tracker
bin/pomctl tracker                                 # live RSSI, a strength bar, warmer/colder

# DHCP, so an associated client gets an address pointed at the device (lands it
# on the portal). Share the portal's subnet; the firewall admits + redirects it.
bin/pomctl module configure dhcp --address 10.42.0.1/24 --pool-start 10.42.0.100 --pool-end 10.42.0.200
bin/pomctl module start dhcp
bin/pomctl dhcp                                    # the pool, and the leases handed out

# enterprise evil twin (802.1X/EAP) — tests whether a client validates the cert
bin/pomctl scope-add allow ssid Corp-WPA2E
bin/pomctl module configure eviltwin --ssid Corp-WPA2E --channel 1 --eap peap-mschapv2
bin/pomctl module start eviltwin                   # scope-gated (the EAP server bring-up is pending)
bin/pomctl eviltwin                                # captured identities + hashes (crackable lines in the evidence file)

# WPA3 transition-mode downgrade: which surveyed networks are downgrade-susceptible
bin/pomctl module start recon                      # the survey feeds the finding
bin/pomctl downgrade                               # the APs in WPA2/WPA3 transition mode (+ each AP's suite, AKMs, MFP)

# MANA pool-beacon (Karma): raise every in-scope network clients ask for
bin/pomctl scope-add allow ssid 'AIR-*'            # scope bounds which names may be beaconed
bin/pomctl module configure mana --channel 6 --ssids AIR-HOME,AIR-CAFE,AIR-WORK
bin/pomctl module start mana                       # beacons only the in-scope names (per-SSID gate)
bin/pomctl mana                                    # the SSIDs beaconed, associated clients, refused names
```

## Testing it

Fast host-side unit checks (no emulator, under a second):

```
python3 tests/rogueap_unit.py   # what it declares, configure validation, the transmit gate
python3 tests/deauth_unit.py    # the frames it builds, and the scope gate
python3 tests/capture_unit.py   # the EAPOL parser, the 22000 lines, the collector
python3 tests/portal_unit.py    # the DNS responder, the sign-in page, credential capture
python3 tests/datawall_unit.py  # the IPv4/TCP/UDP/HTTP/DNS/TLS-SNI parsers and the trust split
python3 tests/pcap_unit.py      # the libpcap writer (header, records, snaplen, round-trip)
python3 tests/clientscan_unit.py # the connect sweep (loopback) and the transmit-gate enforcement
python3 tests/tracker_unit.py   # the RSSI filter, the rolling stats and the warmer/colder trend
python3 tests/mana_unit.py      # the MANA pool-beacon: the per-SSID transmit gate, selection, bssid_for
python3 tests/dhcp_unit.py      # the packet codec, the lease pool, a DISCOVER->ACK round-trip
python3 tests/firewall_unit.py  # the zone ruleset: the captive admit + redirect, isolation
python3 tests/eap_unit.py       # the MSCHAPv2 engine (RFC 2759), the crack lines, the collector
python3 tests/downgrade_unit.py # the RSN/AKM analyzer: WPA2/WPA3/transition/OWE/enterprise + recon
```

And end to end against the emulator — it boots a Flipper One with the shared air
and a medium carrying one client, raises the rogue AP, and watches the client
join (and an out-of-scope SSID be refused on the device):

```
python3 tests/rogueap_check.py  # the rogue AP: AP mode, a client joins, scope-gated, logged
python3 tests/deauth_check.py   # the deauth: a flood reaches the air, clients drop, scope-gated
python3 tests/capture_check.py  # two devices: one injects a handshake, the other captures it
python3 tests/portal_check.py   # the portal: DNS resolves all, the page serves, a login is captured
python3 tests/dhcp_check.py     # dhcp binds udp/67 on the radio, the firewall admits+redirects, a lease is handed out
python3 tests/eviltwin_check.py # eviltwin: listed + scope-gated on the device, the EAP engine runs (RFC vector)
python3 tests/downgrade_check.py # downgrade: recon classifies the real WPA2/WPA3 APs, a transition beacon is flagged
python3 tests/mana_check.py     # two devices: red beacons the pool (a client lands), blue catches the responder
```

Run the device checks one at a time (`capture_check` and `mana_check` boot two).
Needs a Flipper
OS build in the emulator (its `scripts/fetch_os.py`). Standard library only.

## Next

The red modules are all here now — the only remaining red work is the two live
paths the current emulator cannot drive:

- The enterprise evil twin's **802.1X/EAP server bring-up** — our own
  authenticator (or hostapd-wpe where present) that stands the EAP server so the
  credential engine captures a live exchange, not just an injected one.
- A fuller **emulated client in FlipperOneEmu** — one that speaks IP (DHCP, HTTP),
  EAP, and WPA2/WPA3-SAE — so the captive-portal land flow, the enterprise
  exchange and the WPA2 downgrade can each be driven over the air end to end (the
  air transport already carries the frames; the built-in clients only associate
  and send empty DATA).

Then **M5, the blue side**: detecting all of this in the air — rogue and
evil-twin APs, deauth floods, Karma/MANA responders, and (the natural pair with
this increment) WPA3 transition mode and downgrade attempts.
