# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""A clean-room libpcap writer — export the client zone for Wireshark.

The data wall parses the cleartext it understands; sometimes the operator wants
the raw frames too, to open in Wireshark/tcpdump. This is the classic libpcap
(.pcap) file format, written by hand: a 24-byte global header, then each packet
as a 16-byte record header (timestamp, captured length, original length) followed
by its bytes. Pure and tiny — the functions build bytes, and `Writer` wraps a
file so the data wall can tee frames to it as they arrive.

Only the microsecond, little-endian classic format is written (magic a1b2c3d4),
which every analyzer reads; the link type defaults to Ethernet (DLT_EN10MB).
"""
import struct
import time

MAGIC = 0xA1B2C3D4
DLT_EN10MB = 1                   # Ethernet frames (what an AP interface hands up)
SNAPLEN = 65535


def global_header(linktype=DLT_EN10MB, snaplen=SNAPLEN):
    """the 24-byte libpcap file header (microsecond, little-endian)"""
    return struct.pack("<IHHiIII", MAGIC, 2, 4, 0, 0, snaplen, linktype)


def record(data, ts=None, orig_len=None, snaplen=SNAPLEN):
    """one packet record: a 16-byte header then @data (clipped to @snaplen). The
    original length is preserved so a clipped capture still reports the true size."""
    if ts is None:
        ts = time.time()
    sec = int(ts)
    usec = int(round((ts - sec) * 1_000_000))
    if usec >= 1_000_000:                       # rounding spilled into the next sec
        sec += 1
        usec -= 1_000_000
    full = len(data) if orig_len is None else orig_len
    body = data[:snaplen]
    return struct.pack("<IIII", sec, usec, len(body), full) + body


class Writer:
    """append packets to a .pcap file; writes the global header on open"""

    def __init__(self, path, linktype=DLT_EN10MB, snaplen=SNAPLEN):
        self.path = path
        self.snaplen = snaplen
        self.packets = 0
        self.bytes = 0
        self._f = open(path, "wb")
        self._f.write(global_header(linktype, snaplen))
        self._f.flush()

    def write(self, data, ts=None, orig_len=None):
        rec = record(data, ts=ts, orig_len=orig_len, snaplen=self.snaplen)
        self._f.write(rec)
        self.packets += 1
        self.bytes += len(data)
        return len(rec)

    def flush(self):
        try:
            self._f.flush()
        except (OSError, ValueError):
            pass

    def close(self):
        try:
            self._f.close()
        except (OSError, ValueError):
            pass
