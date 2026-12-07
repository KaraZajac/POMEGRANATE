# The panel app (on the device)

POMEGRANATE is one core service with the modules behind it; the clients in front
only talk to the core's API (see [ARCHITECTURE.md](ARCHITECTURE.md)). The **panel
app** is the first of the two clients — a FlipCTL app on the Flipper One's own
screen. It is a **reader**: it opens the core's Unix socket, asks a handful of
read-only ops, and shows, at a glance, what the operator needs while the device
sits in a bag or on a bench with no laptop. It transmits nothing and changes
nothing.

![The on-device panel — overview, access points and modules](../images/panel.png)

*Real captures off the emulated Flipper One's LCD: the panel app under FlipCTL's Python runtime,
reading the core over its Unix socket while recon surveys the emulator's synthetic air.*

## What it shows

Five screens, each headed with its name — and a count on the lists (`ACCESS
POINTS (5)`, `MODULES (3/9)`) — so it is clear which one **Next** has reached.
**Next** (View) cycles through them, **Back** returns home (and closes the app
from home), **Refresh** re-reads now; refreshed every couple of seconds:

- **Home** — the overview: the **engagement** (its name, or `none (idle)`),
  **recon** (`N APs, M stations` and the channel while scanning, or `off`), the
  **running** modules, and the blue detectors' **threats**, worst first — an
  evil-twin / rogue AP (`apwatch`, see [BLUE.md](BLUE.md)) or a deauth flood
  (`deauthwatch`), each with its severity. This is the point of the blue side on
  the device: the alerts on the screen. `No threats detected` when the air is
  clean.
- **Access points** — recon's AP table: each SSID with its channel and security.
- **Stations** — recon's station table: each MAC with what it is probing or
  associated to.
- **Modules** — every module with its running state and a cursor: **Cur** (Edit)
  moves the cursor, **Tog** (OK) starts the selected module if it is stopped and
  stops it if it is running (over the trusted Unix socket); the result shows at
  the top — e.g. `started apwatch`, or a refusal when the core's transmit gate
  says no.
- **Captures** — the evidence the red modules collect: handshakes / PMKIDs,
  captive-portal logins, and enterprise (EAP) credentials, each by what it is and
  a short content hash, never the plaintext. `No captures yet` until something is
  caught.

## How it is built

A FlipCTL app is a `*.fap.py` with a `# /// flipctl … # ///` frontmatter, drawn
with the `flipctl` package that FlipCTL's **Python Runtime** carries (the
catalogue's "Python Runtime"). So the app runs on the device, under that runtime
— not on the host, and not on a fresh device until the runtime has been fetched
once.

The logic is split so it is testable without that runtime:

- `overview_rows(replies)` (pure) turns the core's replies into abstract row
  tuples — `("pair", label, value, dim)`, `("text", …)`, `("rule",)`. A function
  of data only: no sockets, no flipctl. `tests/panel_unit.py` checks it on the
  host.
- `render(rows)` is the thin map from those tuples onto flipctl's `pair` /
  `text` / `rule` widgets, and runs only on the device.
- `Client` is a small reader of the core's Unix socket (one request per
  connection, newline-terminated JSON — the same protocol as
  `pomegranate.api.Client`), which never raises: an unreachable core comes back
  as `{"ok": false}`, and the panel says so.

The `flipctl` import is guarded, so the module imports on the host for the test.

## Running it on the device

```
./flipperoneemu run -n dev --linux --net --wifi --detach
./flipperoneemu app install apps/panel.fap.py --folder Dev --open
```

`--net` is needed twice over: to carry the local file to the guest (through
passt's gateway), and for FlipCTL to fetch the Python Runtime from the catalogue
the first time the app is opened (~15–30 s; it is then on the device's card for
later, offline). Refresh (the right soft key) re-reads the core now; Close
leaves.

Bring up the core first, so the panel has something to read:

```
bin/pomctl set-role wlan0 audit
bin/pomctl engagement-open --name job --operator me --authz SOW-1
bin/pomctl module start recon
bin/pomctl module start apwatch
bin/pomctl module start deauthwatch
```

## Testing it

```
python3 tests/panel_unit.py   # overview_rows (idle / active / worst-first / capped),
                              # the socket client's framing, and the frontmatter
```

The view logic and the socket client are proven on the host, with no emulator and
no flipctl. The on-device render — the thin flipctl layer — is **confirmed** on
the emulator: the panel draws the overview with live recon data. It needs the
network (to fetch the Python Runtime once) and the FlipCTL runtime, so it is not
in the standard-library test suite; to see it, install the runtime and open the
app, give the runtime ~30 s to start, bring it to the front, and
`./flipperoneemu shot -n dev out.png` the panel.

## Next

- The **web UI** (the second client) for the deep work — scope editing, portal
  design, and report generation from the engagement log.
