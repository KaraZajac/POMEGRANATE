#!/usr/bin/env python3
# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Fast host-side unit checks for the libpcap writer (no capture).

    tests/pcap_unit.py

The data wall can tee raw frames to a .pcap for Wireshark, so the file format has
to be exactly right. We build a header and some records, read them back with an
independent struct reader, and confirm the magic, link type, timestamps, the
captured-vs-original length (snaplen clipping preserves the true size), and that
Writer lays down a valid file a real analyzer would open. Standard library.
"""
import pathlib
import struct
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from pomegranate import pcap                             # noqa: E402


class Checks:
    def __init__(self):
        self.failed = 0

    def __call__(self, what, ok, detail=""):
        print(f"{'ok  ' if ok else 'FAIL'}  {what}"
              + (f": {detail}" if detail and not ok else ""))
        if not ok:
            self.failed += 1


def read_pcap(b):
    """an independent reader: (magic, dlt, snaplen, [(sec,usec,incl,orig,data)])"""
    magic, vmaj, vmin, tz, sigfigs, snap, dlt = struct.unpack_from("<IHHiIII", b, 0)
    i, pkts = 24, []
    while i + 16 <= len(b):
        sec, usec, incl, orig = struct.unpack_from("<IIII", b, i)
        i += 16
        pkts.append((sec, usec, incl, orig, b[i:i + incl]))
        i += incl
    return magic, dlt, snap, (vmaj, vmin), pkts


def main():
    c = Checks()

    # --- the global header -------------------------------------------------
    gh = pcap.global_header()
    magic, dlt, snap, ver, _ = read_pcap(gh)
    c("the global header is 24 bytes", len(gh) == 24)
    c("the global header carries the classic magic, version 2.4",
      magic == 0xA1B2C3D4 and ver == (2, 4))
    c("the link type defaults to Ethernet and snaplen to 65535",
      dlt == pcap.DLT_EN10MB and snap == 65535)

    # --- a single record ---------------------------------------------------
    rec = pcap.record(b"\x01\x02\x03\x04", ts=1234.000005)
    sec, usec, incl, orig = struct.unpack_from("<IIII", rec, 0)
    c("a record splits the timestamp into seconds and microseconds",
      sec == 1234 and usec == 5, (sec, usec))
    c("a record reports the captured and original lengths and the bytes",
      incl == 4 and orig == 4 and rec[16:] == b"\x01\x02\x03\x04", (incl, orig))

    # --- snaplen clipping keeps the true original length ------------------
    big = pcap.record(b"A" * 100, ts=1.0, snaplen=10)
    sec, usec, incl, orig = struct.unpack_from("<IIII", big, 0)
    c("snaplen clips the stored bytes but keeps the original length",
      incl == 10 and orig == 100 and big[16:] == b"A" * 10, (incl, orig))

    # --- a microsecond that rounds up to the next second ------------------
    spill = pcap.record(b"x", ts=2.9999996)
    sec, usec, _, _ = struct.unpack_from("<IIII", spill, 0)
    c("a timestamp that rounds up spills into the next second, not 1e6 usec",
      sec == 3 and usec == 0, (sec, usec))

    # --- the Writer lays down a whole, re-readable file -------------------
    with tempfile.TemporaryDirectory() as td:
        path = str(pathlib.Path(td) / "cap.pcap")
        w = pcap.Writer(path)
        frames = [b"\xaa\xbb" + b"\x00" * 20, b"\xcc\xdd\xee", b"Z" * 60]
        for i, fr in enumerate(frames):
            w.write(fr, ts=1000 + i)
        w.close()
        raw = pathlib.Path(path).read_bytes()
        magic, dlt, snap, ver, pkts = read_pcap(raw)
        c("the writer's file opens with the classic header",
          magic == 0xA1B2C3D4 and dlt == pcap.DLT_EN10MB)
        c("the writer wrote every packet, in order, with its bytes",
          len(pkts) == 3 and [p[4] for p in pkts] == frames, [len(p[4]) for p in pkts])
        c("the writer counts packets and bytes",
          w.packets == 3 and w.bytes == sum(len(f) for f in frames), (w.packets, w.bytes))
        c("writer.close() is safe to call twice", pcap_close_twice(w))

    print(f"{'PASS' if not c.failed else 'FAIL'}: {c.failed} failed")
    return 1 if c.failed else 0


def pcap_close_twice(w):
    try:
        w.close()
        return True
    except Exception:                                    # noqa: BLE001
        return False


if __name__ == "__main__":
    sys.exit(main())
