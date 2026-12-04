# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""BLE advertising data — the parser behind Bluetooth recon.

The Flipper One (like the WiFi Pineapple Pager) has Bluetooth; a blue-side BLE
scan is a natural audit source. The live scan needs BT hardware and a stack
(BlueZ HCI LE scan) that the emulator image does not carry, so the module
(blescan.py) gates it honestly. This module is the host-testable half: the pure
parser for the advertising-data (AD) structures every BLE advertisement carries —
flags, the local name, service UUIDs, the TX power, the appearance, and
manufacturer-specific data — which is what a device table is built from.

Each AD structure is ``length (1) | type (1) | data (length-1)`` (Bluetooth Core,
Vol 3, Part C, §11); this walks them tolerantly and never raises on a truncated
or garbage payload.
"""

AD_FLAGS = 0x01
AD_UUID16_INC, AD_UUID16 = 0x02, 0x03
AD_UUID128_INC, AD_UUID128 = 0x06, 0x07
AD_NAME_SHORT, AD_NAME = 0x08, 0x09
AD_TX_POWER = 0x0A
AD_APPEARANCE = 0x19
AD_MFG = 0xFF


def parse_adv(data):
    """parse a BLE advertising payload into a dict. Tolerant of truncation."""
    out = {"flags": None, "name": None, "services": [], "tx_power": None,
           "appearance": None, "mfg": None}
    i, n = 0, len(data)
    while i < n:
        length = data[i]
        if length == 0 or i + 1 + length > n:
            break
        ad_type = data[i + 1]
        val = data[i + 2:i + 1 + length]
        if ad_type == AD_FLAGS and val:
            out["flags"] = val[0]
        elif ad_type in (AD_NAME_SHORT, AD_NAME):
            out["name"] = val.decode("utf-8", "replace")
        elif ad_type in (AD_UUID16_INC, AD_UUID16):
            for j in range(0, len(val) - 1, 2):
                out["services"].append(val[j:j + 2][::-1].hex())
        elif ad_type in (AD_UUID128_INC, AD_UUID128):
            for j in range(0, len(val) - 15, 16):
                out["services"].append(val[j:j + 16][::-1].hex())
        elif ad_type == AD_TX_POWER and val:
            tx = val[0]
            out["tx_power"] = tx - 256 if tx >= 128 else tx     # signed int8
        elif ad_type == AD_APPEARANCE and len(val) >= 2:
            out["appearance"] = int.from_bytes(val[:2], "little")
        elif ad_type == AD_MFG and len(val) >= 2:
            out["mfg"] = {"company": int.from_bytes(val[:2], "little"),
                          "data": val[2:].hex()}
        i += 1 + length
    return out
