# The wired side

The Flipper One's two Gigabit Ethernet ports (`end0` / `end1`) are POMEGRANATE's
wired side (M7): wired **reconnaissance** — who and what is on the segment, learnt
by listening — and a two-port **inline bridge** for 802.1X / NAC-bypass testing.
Like the Wi-Fi side, it begins with a clean-room parser.

## Wired discovery (the parser)

`wired.py` is the wired analogue of `dot11.py`: a pure, defensive parser for the
frames a switch and its neighbours put on the wire unasked.

- **Ethernet + 802.1Q** — `parse_ethernet` reads the addresses and EtherType,
  peels VLAN tags (a C-TAG and a stacked S-TAG), and recognises an 802.3 length
  field (LLC framing, as CDP uses).
- **LLDP** (IEEE 802.1AB, EtherType `0x88cc`) — `parse_lldp` reads the chassis and
  port ids, the system name and description, the capabilities, management
  addresses, and the IEEE 802.1 port VLAN id and VLAN names.
- **CDP** (Cisco, over LLC/SNAP to `01:00:0c:cc:cc:cc`) — `parse_cdp` reads the
  device id, port, platform, software, native VLAN, VTP domain, capabilities and
  addresses, with or without the leading LLC/SNAP header.
- `neighbour(frame)` folds an LLDP or CDP announcement into one uniform view —
  device, port, platform, native VLAN, management addresses, and the VLANs seen —
  the single entry wired recon records.

DHCP on the wire is read by the existing `dhcp` codec, not re-implemented here.
Every accessor is bounds-checked; a short or malformed frame yields an object
with `ok` false, never an exception (a wire carries plenty of both). Host-tested
with synthetic frames in `tests/wired_unit.py`.

## Wired recon (the module)

`wiredrecon.py` is the wired sibling of `recon`: a module (side both, needs a
wired port in the `target` role, transmits nothing) that captures on that port
with an `AF_PACKET` raw socket and keeps a live picture:

- **neighbours** — each LLDP or CDP announcement folded into one record (the
  device, the port you are on, the platform, the native VLAN, management
  addresses), with first/last seen and a count;
- **VLANs** — every VLAN id seen and how: an 802.1Q tag on the wire, or a
  switch's native VLAN learnt from LLDP/CDP;
- **the network** — the addressing a DHCP offer or ack on the wire reveals
  (the offered address, mask, gateway, DNS, domain, lease and server), read by
  the existing `dhcp` codec, without configuring anything;
- **hosts** — the segment's IP hosts, from the source MAC and IP of the IPv4 and
  ARP frames seen: a passive inventory that transmits nothing.

The picture is pure — fed parsed frames — so it is host-tested without hardware
(`tests/wiredrecon_unit.py`); the capture runs on the device. The core serves it
as the open `wired` op (`pomctl wired`). On the emulator it is driven end to
end: the second Ethernet port wired to a stream socket (`run --lan`), LLDP and
CDP injected as a switch would put them on the wire, and the module catching
them (`tests/wired_check.py`).

## Next

- The two-port **inline bridge** (`end0` ↔ `end1`), transparent, for
  802.1X / NAC-bypass testing.
- Active **reachability** — an ARP or ping sweep of the segment — as a
  scope-gated, transmitting step (wired recon itself only listens).
