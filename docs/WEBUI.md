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

## What it shows

This increment is the **read-only dashboard** — the browser's view of everything
the panel shows, with room to breathe. It polls the core's open (no-token) ops
every couple of seconds and lays them out on one page:

- **Status cards** — the **engagement** (and whether it may transmit), **recon**
  (APs / stations and the channel while scanning), the **uplink** (which one is
  live, and whether forwarding is on), and the **firewall** (zone policy
  applied).
- **Threats** — the blue detectors' findings, worst first: an evil-twin / rogue
  AP (`apwatch`) or a deauth flood (`deauthwatch`), each with its severity and
  the detail that explains it. `No threats detected` when the air is clean.
- **Modules** — every module with its side (red / blue), whether it puts energy
  on the air, and its running state.
- **Access points** and **Stations** — recon's full tables: each AP's SSID,
  BSSID, channel, band, security suite (with a `downgrade` badge on a WPA2/WPA3
  transition network) and signal; each station's MAC, leaked device name, what
  it is probing or associated to, and signal.
- **Captures** — the evidence the red modules collect, grouped: handshakes /
  PMKIDs, captive-portal logins, and enterprise (EAP) credentials — each by what
  it is and a short content hash, **never the plaintext** (the plaintext stays an
  on-device evidence file; only a username and a hash reach the API and the log).

The connection pill shows `live` or `unreachable`; a banner names the reason when
the core cannot be reached.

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

The start/stop controls and the editors (scope, portal) change state, so they
carry the first-run token; they arrive in the increments below.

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
python3 tests/webui_unit.py   # the core serves the page as text/html; the page
                              # is self-contained and names every op it polls;
                              # the read-only page never embeds the token; and
                              # the whole read-only data path answers over HTTP
```

Being plain HTTP, the web UI is **fully host-testable** — no FlipCTL runtime and
no emulator. The unit test proves the serving and the entire read-only data path
against a real core over a loopback listener. The page's **rendering** is
confirmed in a headless browser against a core seeded with a representative
picture (an open-twin, a deauth flood, five APs, three stations, and captures);
the data those renderers consume is the same shape the unit test checks against
the live core.

## Next

- **Start / stop** a module from the browser (token-gated, like the panel's
  Modules screen).
- **Scope editing** — view and edit the engagement's allow/deny lists.
- **Portal design** — edit the sign-in page the captive / evil portal serves.
- **Report generation** — build a client report from the engagement log
  (`docs/ENGAGEMENT.md`).
