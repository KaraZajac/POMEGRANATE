# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""A BLE advertising capture off a raw HCI socket — the I/O under blescan.

The Bluetooth analogue of ``sniff.py``: open a raw HCI socket on the controller,
turn on an LE scan, and hand up each advertising report as ``(addr, adv, rssi)``.
blescan owns the device table and the parser (``ble.py``); this only reads. Root,
Linux, standard library only (``AF_BLUETOOTH``). Modelled on the published HCI
LE commands and the LE Advertising Report event.
"""
import fcntl
import socket
import struct

AF_BLUETOOTH = getattr(socket, "AF_BLUETOOTH", 31)
BTPROTO_HCI = getattr(socket, "BTPROTO_HCI", 1)
SOL_HCI = getattr(socket, "SOL_HCI", 0)
HCI_FILTER = getattr(socket, "HCI_FILTER", 2)
HCIDEVUP = 0x400448C9           # _IOW('H', 201, int): bring a controller up

# opcodes (OGF 0x08 LE controller): set scan parameters, set scan enable
OP_SCAN_PARAMS = (0x08 << 10) | 0x000B
OP_SCAN_ENABLE = (0x08 << 10) | 0x000C


def open_hci(dev=0, timeout=0.3):
    """a raw HCI socket on controller @dev, every event passed through. Brings
    the controller up first (best effort — it may already be up, or owned by
    BlueZ)."""
    s = socket.socket(AF_BLUETOOTH, socket.SOCK_RAW, BTPROTO_HCI)
    try:
        fcntl.ioctl(s.fileno(), HCIDEVUP, dev)
    except OSError:
        pass                        # already up, or managed elsewhere
    # hci_filter: all event types, all events (16 octets)
    s.setsockopt(SOL_HCI, HCI_FILTER,
                 struct.pack("<IIIH2x", 0xffffffff, 0xffffffff, 0xffffffff, 0))
    s.bind((dev,))
    s.settimeout(timeout)
    return s


def _cmd(sock, opcode, params=b""):
    """send one HCI command packet (type 0x01)"""
    sock.send(bytes([0x01]) + struct.pack("<H", opcode)
              + bytes([len(params)]) + params)


def set_scan(sock, enable):
    """turn the LE scan on or off. On: an active scan, so scan responses (names)
    come too; duplicates not filtered, so a rotating/spamming advertiser is seen
    each time."""
    if enable:
        _cmd(sock, OP_SCAN_PARAMS,
             bytes([0x01]) + struct.pack("<HH", 0x0010, 0x0010) + bytes([0, 0]))
    _cmd(sock, OP_SCAN_ENABLE, bytes([1 if enable else 0, 0]))


def reports(sock, stop):
    """yield ``(addr, adv_bytes, rssi)`` from LE Advertising Report events until
    @stop() is true. A recv timeout is how a quiet air passes time, not an error;
    a malformed event is skipped, never raised."""
    while not stop():
        try:
            pkt = sock.recv(1024)
        except socket.timeout:
            continue
        except OSError:
            return
        # 0x04 event, 0x3e LE Meta, subevent 0x02 LE Advertising Report
        if len(pkt) < 5 or pkt[0] != 0x04 or pkt[1] != 0x3e or pkt[3] != 0x02:
            continue
        p, i = pkt[3:], 2
        for _ in range(p[1]):                       # num_reports
            if i + 9 > len(p):
                break
            addr = p[i + 2:i + 8][::-1]
            n = p[i + 8]
            data = p[i + 9:i + 9 + n]
            rssi = p[i + 9 + n] if i + 9 + n < len(p) else 0
            i += 10 + n
            yield (":".join("%02x" % b for b in addr), bytes(data),
                   rssi - 256 if rssi > 127 else rssi)
