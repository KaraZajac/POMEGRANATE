# The engagement model

Everything POMEGRANATE does happens inside an **engagement**: a named, scoped, logged
session. There is no "just run it" mode for anything that transmits. This is how a
professional wireless assessment is already run — a defined scope and an evidence trail — and
it is built into the core rather than left to each operator.

## What an engagement is

- **Identity.** A name, the operator, the client, an **authorization reference** (the ticket,
  statement-of-work, or permission-to-test id), and a start and optional end time.
- **Scope.** What the engagement is allowed to touch (below).
- **Log.** An append-only record of everything done (below).
- **Captures.** Files produced, under `engagements/<id>/captures/`, each with metadata.

The core will not start a transmitting module until an engagement exists with an
authorization reference and a non-empty allow-scope. Passive work (a receive-only survey, the
blue detectors) can run before then, because listening is not acting.

## Scope

Scope is an **allow-list** and a **deny-list** over:

- SSIDs (exact, or a pattern),
- BSSIDs (a MAC, or an OUI prefix),
- client MACs,
- wired networks (CIDRs, VLAN ids),
- the channels and bands transmission is permitted on.

A target is in scope when it matches the allow-list and matches nothing in the deny-list.

- **Deny always wins** over allow.
- **The allow-list fails closed.** Empty means nothing is in scope, so a fresh engagement can
  attack nothing until you say what it may touch. There is deliberately no "all" shortcut for
  the allow-list of a transmitting action.
- **An end time, once set, is enforced.** After it, transmitting modules refuse.

### How it is enforced

- **Passive modules** (recon, the blue detectors) may *observe* the whole air — receiving is
  lawful and is how you find rogue devices in the first place — but by default only *record*
  in-scope subjects. "Observe all" is a conscious per-engagement setting for situational
  awareness; it never grants permission to transmit.
- **Active modules** (rogue AP, deauth, evil twin, portal, downgrade) get their targets from
  the core, and the core validates every target and every transmit against the scope before
  the module may act. A module cannot widen its own scope.

## The log

Append-only, one per engagement. It records, each with a wall-clock and monotonic timestamp
and a device position — a live GNSS fix (NMEA off the 5G modem, a `/dev/gnss*` node, or a USB
puck, read in the background) when one is fresh, or a manual site fix the operator sets with
`set-location`:

- the engagement opening, scope edits, and the operator's affirmation of authorization;
- every module start and stop;
- every transmit, and every target acted on;
- every capture, referenced by content hash;
- every firewall drop from a client or target zone toward management.

The log is the evidence trail. It is what the report is built from, and it is why scope edits
and authorization are themselves logged — so the record shows not just what was done but what
it was permitted to do at the time.

The affirmation is made at first run: `pomctl setup` (or `pomctl affirm`) shows the terms
(`pomegranate/authorization.py`), the operator accepts them explicitly, and the acceptance —
the operator, the terms version and a SHA-256 of the terms, timestamped — is written as
`engagement.affirmed` and shown on the report cover. It is recorded as evidence, not as a
second gate: whether a module may transmit still turns on the authorization reference and a
non-empty allow-scope. See [PACKAGING.md](PACKAGING.md#first-run) for the one-step setup.

## Captures

Stored under `engagements/<id>/captures/`, each with metadata: time, position, interface,
module, and the in-scope target it belongs to. Handshake and PMKID material is written in
crackable formats for off-device work. The `engagements/` tree is git-ignored; it is
operational data, not part of the repository.

## Report

Built from the log, not re-derived from memory: the authorization reference and scope on the
cover, a timeline of what was done, the findings per module, and the captures. Report
generation is a core feature (M6), because the write-up is where an assessment's time
actually goes.

It is built by `pomegranate/report.py` — pure: the engagement, its log and the captures in, a
structured report and a Markdown rendering out — and served over the open `engagement.report`
API op, so every client emits the identical document: `bin/pomctl report` prints it, and the
web UI ([WEBUI.md](WEBUI.md)) previews it and downloads it as Markdown.

## Fail-closed, in one place

The defaults all fail toward doing nothing: no engagement, no transmitting; empty allow-list,
nothing in scope; past the end time, nothing transmits; scope checked at the core for every
active module. One chokepoint, closed by default, is easier to trust than a rule repeated in
every module — and it is the same property that makes the tool's output a clean record for
the client.
