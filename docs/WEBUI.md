# The web UI (served by the core)

POMEGRANATE is one core service with the modules behind it; the clients in front
only talk to the core's API (see [ARCHITECTURE.md](ARCHITECTURE.md)). The **web
UI** is the second of the two clients — the panel app ([PANEL.md](PANEL.md)) is
the first. Where the panel is the glance on the device's own screen, the web UI
is the deep work from a browser: it is **served by the core itself**, over the
same HTTP transport the API rides (see [CORE.md](CORE.md)), bound to the
**management interface only**. The firewall keeps that interface unreachable from
a client or target network, so the browser is for the operator on the management
side, and the device still works standalone without it.

![The web UI dashboard](../images/dashboard.png)

A sidebar SPA themed in Catppuccin (dark Mocha / light Latte): the live dashboard
above, plus Recon, Modules, Campaigns, the Portal editor, the Data wall, Client
scan, the Signal tracker, Scope, the Report, and Settings — each a client of the
same `POST /api`.

![The modules view](../images/modules.png)

## What it shows

The dashboard is the browser's view of everything the panel shows, with room to
breathe. It polls the core's open (no-token) ops every couple of seconds and lays
them out on one page:

- **Status cards** — the **engagement** (and whether it may transmit), **recon**
  (APs / stations and the channel while scanning), the **uplink** (which one is
  live, and whether forwarding is on), and the **firewall** (zone policy
  applied).
- **Threats** — the blue detectors' findings, worst first: an evil-twin / rogue
  AP (`apwatch`) or a deauth flood (`deauthwatch`), each with its severity and
  the detail that explains it. `No threats detected` when the air is clean.
- **Modules** — every module with its side (red / blue), whether it puts energy
  on the air, and its running state. Once the UI is **unlocked** (see below), each
  row has a **Start / Stop** button: it calls `module.start` / `module.stop` with
  the token, and the result shows as a toast — `started apwatch`, or the core's
  refusal when the transmit gate says no (`rogue-ap: refused — no active
  engagement`). The gate still decides; the button only asks.
- **Campaigns** — templated automated runs (reconnaissance, a blue watch, a
  passive client assessment). Pick a template and optionally a duration and
  **Run**: the core brings the modules up, holds for the dwell, brings them down,
  and generates the report (delivering it if a URL is given). Gated; the state
  shows the phase, and **Stop** ends the dwell early.
- **Scope** — the engagement's **allow** and **deny** lists, by subject kind
  (`ssid`, `bssid`, `client`, `net`, `channel`), shown as removable chips. The
  scope arrives inside the `engagement` reply the page already polls, so it is
  read with no token. Once **unlocked**, an add row (list · kind · value, with a
  per-kind format hint) adds an entry and each chip's `×` removes one, through
  the gated `scope.add` / `scope.remove`. **Deny wins and an empty allow-list is
  in scope of nothing** — the page says so in place when the allow-list is empty,
  the state in which no module may transmit.
- **Portal page** — the sign-in page the captive / evil portal serves. Its
  **title** and **message** (the pretext a landed client reads) are editable, with
  a **live preview** of the page the client is served beside the form. Once
  **unlocked**, Save writes them through the gated `module.configure`; the core
  keeps `configure` to a stopped portal, so Save is disabled while the portal is
  running and the page says to stop it first. Revert re-reads the saved page. The
  text goes in as text — a title can't script the dashboard.
- **Access points** and **Stations** — recon's full tables: each AP's SSID,
  BSSID, channel, band, security suite (with a `downgrade` badge on a WPA2/WPA3
  transition network) and signal; each station's MAC, leaked device name, what
  it is probing or associated to, and signal. A **Download WiGLE .csv** under the
  access-point table exports the survey in the WiGLE wardriving format, geotagged
  by the current position (open op, no token) — `pomctl wigle` gives the same CSV.
- **Captures** — the evidence the red modules collect, grouped: handshakes /
  PMKIDs, captive-portal logins, and enterprise (EAP) credentials — each by what
  it is and a short content hash, **never the plaintext** (the plaintext stays an
  on-device evidence file; only a username and a hash reach the API and the log).
- **Report** — the client deliverable, built **by the core** from the
  engagement's append-only log. **Generate report** fetches `engagement.report`
  (an open op — the same evidence the dashboard already shows), renders the
  Markdown in place, and offers it as a **`.md` download** (named for the
  engagement) or a **copy**: the authorization and scope on the cover, a timeline
  of what was done, a summary, and the captures by content hash. The same report
  comes from `bin/pomctl report`. Once **unlocked**, **Deliver** POSTs it to a
  collector URL you give (`engagement.deliver`, gated — it sends the report
  off-device) — the general form of emailing or exfiltrating a report;
  `bin/pomctl deliver --url …` does the same.

The connection pill shows `live` or `unreachable`; a banner names the reason when
the core cannot be reached. A second pill shows `read-only` or `unlocked`.

## Unlocking (the token)

Monitoring needs no token — the dashboard reads the open ops. The controls that
change state (start/stop, scope editing and the portal page) carry the first-run
token, so the page has an **Unlock** button: it reveals a field, you paste the token, and
the page verifies it against the gated `token` op before enabling the controls.
Get the token on the device with:

```
bin/pomctl token            # prints it over the local socket
```

The token is held in that browser tab's `sessionStorage` only — it is sent to the
core as an `Authorization: Bearer` header, is never written back into the page,
and never persists beyond the tab. **Lock** clears it.

## How it is built

The page is a single self-contained file (`pomegranate/webui.html`) with its CSS
and JavaScript inline and **no external resources** — no CDN, no web fonts — so it
loads on a device with no internet. `pomegranate/webui.py` loads it and the core
serves it from `GET /` (and `/ui`); `GET /health` stays the JSON health probe,
and `POST /api` is the unchanged JSON API.

In the browser it is a client of `POST /api`, exactly as the panel is a client of
the Unix socket: one `fetch` per op, the replies rendered into the page. It reads
only the **open** ops, so it needs no token to monitor. All air-sourced strings
(SSIDs, probe lists, device names) are written with `textContent`, never as
markup — a hostile SSID cannot script the page.

The start/stop controls, the scope editor and the portal page editor carry the
token (above), all on the one unlock. `api(op, args)` adds the `Authorization: Bearer`
header whenever a token is held, so one code path serves both the open polls and
the gated writes — the core enforces which ops require it.

The **report** is an open op: the browser fetches `engagement.report` on demand
(not in the poll), shows the Markdown as text, and builds the `.md` download
client-side with a `Blob`. The core assembles it in `pomegranate/report.py` (pure:
engagement + log + captures in, a structured report and a Markdown rendering out),
so the web UI and `pomctl report` emit the identical document.

## Reaching it

The core serves the UI on the management address(es) at the HTTP port (8730 by
default):

```
http://<management-ip>:8730/
```

`bin/pomctl status` reports the HTTP addresses the core is bound to. Bring the
core up with something to read first, e.g.:

```
bin/pomctl set-role wlan0 audit
bin/pomctl engagement-open --name job --operator me --authz SOW-1
bin/pomctl module start recon
bin/pomctl module start apwatch
bin/pomctl module start deauthwatch
```

## Testing it

```
python3 tests/webui_unit.py   # the core serves the page as text/html; it is
                              # self-contained, names every op it polls, and every
                              # element its script looks up exists; the read-only
                              # page never embeds the token; the whole read-only
                              # data path answers over HTTP; module.start/stop is
                              # token-gated over HTTP and round-trips; and the
                              # scope editor's scope.add/remove is token-gated,
                              # round-trips, and the open read path + scope.check
                              # reflect it; and the portal editor's module.configure
                              # is token-gated and the open portal op reflects the
                              # saved title/message; and the open engagement.report
                              # op builds a Markdown client report from the log
```

```
python3 tests/report_unit.py  # the pure report builder: cover, scope, summary,
                              # timeline, capture mapping, hash shortening,
                              # Markdown escaping, and the empty-engagement case
```

Being plain HTTP, the web UI is **fully host-testable** — no FlipCTL runtime and
no emulator. The unit test proves the serving, the entire read-only data path, and
the gated write paths — start/stop, the scope editor and the portal page editor —
against a real core over a loopback listener. The page's **rendering and
interaction** are confirmed in a headless browser (driven over the DevTools
Protocol) against a core seeded with a representative picture (an open-twin, a
deauth flood, five APs, three stations, captures, a populated scope, and the portal
page) and the token gate: the unlock → verify flow runs, a module flips state, a
scope entry is added through the form and removed by its chip, the portal
title/message is edited (the preview tracking the inputs) and saved, and the report
is generated and **downloaded as a real `.md` file** — each with its toast, and the
browser console clean. The data and the calls that drive it are the same shapes the
unit test checks against the live core.

## Next

The web UI's planned work (M6) is complete: the read-only dashboard, the
token-gated controls (start/stop, scope, portal), and the engagement report.
Further ideas, none blocking:

- **Richer portal templating** — beyond the title and message, selectable field
  sets and theming for the sign-in page (a `portal.py` increment).
- **Report polish in the browser** — print / PDF styling and per-section
  filtering of the generated report.
