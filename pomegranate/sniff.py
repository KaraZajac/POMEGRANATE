# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Capturing frames off a monitor interface, for recon.

A packet socket on a monitor interface hands up every 802.11 frame it hears,
radiotap and all; this turns that into a stream of parsed `Frame`s. It is the
I/O layer under the recon survey — the survey owns the radio and the channel
hopping, this only reads. Root, and Linux-only (`AF_PACKET`).
"""
import socket
import time

from . import dot11

ETH_P_ALL = 3


def open_monitor(iface, timeout=0.3):
    """a packet socket bound to @iface, reading every frame it hears"""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                      socket.htons(ETH_P_ALL))
    s.bind((iface, 0))
    s.settimeout(timeout)
    return s


def frames(sock, seconds=None, stop=None, bufsize=65536):
    """yield parsed `Frame`s from @sock until @seconds elapse or @stop() is
    true; only frames that parsed (`ok`) are yielded. A recv timeout is how the
    loop notices time passing on a quiet channel, so it is not an error."""
    end = None if seconds is None else time.monotonic() + seconds
    while True:
        if end is not None and time.monotonic() >= end:
            return
        if stop is not None and stop():
            return
        try:
            pkt = sock.recv(bufsize)
        except socket.timeout:
            continue
        except OSError:
            return
        f = dot11.parse(pkt)
        if f.ok:
            yield f


def capture(iface, seconds, bufsize=65536):
    """open @iface, capture for @seconds, and return the list of parsed frames"""
    s = open_monitor(iface)
    try:
        return list(frames(s, seconds=seconds, bufsize=bufsize))
    finally:
        s.close()
