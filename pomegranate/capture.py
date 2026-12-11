# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""Handshake and PMKID capture — the evidence engine.

It listens on the audit radio for the WPA 4-way handshake and the RSN PMKID, and
writes them in hashcat's 22000 format for off-device cracking — the device never
cracks. A PMKID comes from a single message-1 (no client need even finish
associating); a handshake is message-1's ANonce paired with message-2's MIC. It
transmits nothing — pair it with the deauth module to shake a handshake loose.

The parsing and the 22000 formatting are pure (and exhaustively unit-tested): the
radio and the thread wrap them, as in recon. Each capture is stamped into the
engagement log by the SHA-256 of its 22000 line, so the evidence is traceable.
"""
import hashlib
import os
import struct
import threading

from . import dot11, radio, sniff
from .module import Module, ModuleError, audit_wifi, register

CAPMON = "pomcap0"              # capture's own monitor vif
_LLC_EAPOL = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"       # SNAP header, EtherType
_RSN_PMKID_KDE = b"\x00\x0f\xac\x04"                    # OUI 00-0F-AC, type 4


def _hx(mac):
    return mac.replace(":", "").lower()


# --- the EAPOL-Key parser (pure) -----------------------------------------

def eapol_payload(f):
    """the 802.1X payload of a data frame carrying EAPOL, or None"""
    if f.type != dot11.DATA or not f.raw:
        return None
    off = 24
    if f.to_ds and f.from_ds:
        off += 6                            # a 4-address (WDS) header
    if f.subtype & 0x08:
        off += 2                            # QoS control
    body = f.raw
    if len(body) < off + 8 or body[off:off + 8] != _LLC_EAPOL:
        return None
    return body[off + 8:]


def parse_key(payload):
    """parse an 802.1X EAPOL-Key payload into the fields a capture needs, or
    None if it is not a well-formed EAPOL-Key frame."""
    if len(payload) < 4 or payload[1] != 3:             # type 3 = EAPOL-Key
        return None
    k = payload[4:]
    if len(k) < 95:
        return None
    key_info = struct.unpack_from(">H", k, 1)[0]
    nonce = k[13:45]
    mic = k[77:93]
    kd_len = struct.unpack_from(">H", k, 93)[0]
    key_data = k[95:95 + kd_len]
    ack = bool(key_info & 0x0080)
    has_mic = bool(key_info & 0x0100)
    secure = bool(key_info & 0x0200)
    if ack and not has_mic:
        msg = 1
    elif has_mic and not ack and not secure:
        msg = 2
    elif ack and has_mic:
        msg = 3
    elif has_mic and not ack and secure:
        msg = 4
    else:
        msg = 0
    return {"msg": msg, "nonce": nonce, "mic": mic, "key_data": key_data,
            "payload": payload, "key_info": key_info}


_MIC_OFFSET = 4 + 77            # 802.1X header + the MIC's offset in the key body
_MIC_LEN = 16


def zero_mic(eapol):
    """@eapol (an 802.1X EAPOL-Key frame) with its 16-byte Key-MIC zeroed.

    The handshake MIC is HMAC(KCK, EAPOL-with-the-MIC-field-zeroed): the sender
    zeroes the MIC field, computes the HMAC over the frame, then fills the MIC
    in. A cracker must therefore hash the frame with the MIC zeroed. hashcat's
    22000 loader does NOT zero it — it hashes the EAPOL field as given and
    compares to the separate MIC field — so the generator must (hcxpcapngtool
    does exactly this). If the EAPOL keeps its real MIC, the MIC is part of its
    own preimage and no candidate, not even the right password, can ever match.
    The Key-MIC sits at byte 81 of the frame (4-byte 802.1X header + offset 77
    into the key body, where parse_key reads ``mic = k[77:93]``)."""
    if len(eapol) < _MIC_OFFSET + _MIC_LEN:
        return eapol
    return (eapol[:_MIC_OFFSET] + b"\x00" * _MIC_LEN
            + eapol[_MIC_OFFSET + _MIC_LEN:])


def pmkid_of(key_data):
    """the RSN PMKID from an EAPOL-Key's key data, or None (zero PMKID = none)"""
    i = 0
    while i + 2 <= len(key_data):
        if key_data[i] != 0xdd:
            break
        ln = key_data[i + 1]
        kde = key_data[i + 2:i + 2 + ln]
        if kde[:4] == _RSN_PMKID_KDE and len(kde) >= 20 and any(kde[4:20]):
            return kde[4:20]
        i += 2 + ln
    return None


# --- the 22000 lines (pure) ----------------------------------------------

def line_pmkid(pmkid, ap, sta, essid):
    return (f"WPA*01*{pmkid.hex()}*{_hx(ap)}*{_hx(sta)}*"
            f"{essid.encode().hex()}***")


def line_handshake(mic, ap, sta, essid, anonce, m2_eapol):
    return (f"WPA*02*{mic.hex()}*{_hx(ap)}*{_hx(sta)}*{essid.encode().hex()}*"
            f"{anonce.hex()}*{m2_eapol.hex()}*00")


def _digest(line):
    return hashlib.sha256(line.encode()).hexdigest()


# --- the collector (pure) ------------------------------------------------

class Collector:
    """builds PMKID and handshake captures from the frames it is fed"""

    def __init__(self):
        self.essids = {}            # bssid -> ssid
        self.pairs = {}             # (ap, sta) -> {anonce, m2_mic, m2_eapol}
        self.captures = []          # the 22000 captures, de-duplicated
        self._seen = set()          # hashes already captured

    def feed(self, f):
        if not f.ok:
            return
        if f.name in ("beacon", "probe-resp") and f.ssid and f.bssid:
            self.essids[f.bssid] = f.ssid
            return
        payload = eapol_payload(f)
        if payload is None:
            return
        key = parse_key(payload)
        if key is None or key["msg"] == 0:
            return
        ap, sta = self._ap_sta(f)
        if ap is None:
            return
        slot = self.pairs.setdefault((ap, sta), {})
        if key["msg"] == 1:
            slot["anonce"] = key["nonce"]
            pmkid = pmkid_of(key["key_data"])
            if pmkid:
                self._emit("pmkid", ap, sta,
                           line_pmkid(pmkid, ap, sta, self._essid(ap)))
        elif key["msg"] == 2:
            slot["m2_mic"] = key["mic"]
            # the 22000 EAPOL field must carry a zeroed Key-MIC (see zero_mic),
            # or the handshake line cannot be cracked
            slot["m2_eapol"] = zero_mic(key["payload"])
        if "anonce" in slot and "m2_mic" in slot:
            self._emit("handshake", ap, sta,
                       line_handshake(slot["m2_mic"], ap, sta, self._essid(ap),
                                      slot["anonce"], slot["m2_eapol"]))

    def _ap_sta(self, f):
        # the AP is the BSSID; the station is the other address of the pair
        ap = f.bssid
        if ap is None:
            return None, None
        sta = f.receiver if f.from_ds else f.transmitter
        return ap, sta

    def _essid(self, ap):
        return self.essids.get(ap, "")

    def _emit(self, kind, ap, sta, line):
        h = _digest(line)
        if h in self._seen:
            return
        self._seen.add(h)
        self.captures.append({"kind": kind, "ap": ap, "sta": sta,
                              "essid": self._essid(ap), "hash": h, "line": line})


# --- the module ----------------------------------------------------------

@register
class Capture(Module):
    NAME = "capture"
    SIDE = "red"
    INTERFACES = ("audit",)
    TRANSMITS = False

    def __init__(self, core):
        super().__init__(core)
        self._channel = 6
        self._iface = None
        self._mon = None
        self._thread = None
        self._stop = threading.Event()
        self._collector = Collector()
        self._error = None

    def configure(self, channel=None):
        if self.running():
            raise ModuleError("capture: configure it before starting it")
        if channel is not None:
            self._channel = int(channel)

    def start(self):
        if self.running():
            return
        if not radio.available():
            raise ModuleError("capture: iw/ip not found (cannot drive the "
                              "radio)")
        iface = audit_wifi(self.core.state_dir)
        if not iface:
            raise ModuleError("capture: no audit radio — give a Wi-Fi interface "
                              "the audit role first")
        try:
            self._mon = radio.monitor_up(iface, mon=CAPMON)
            radio.set_channel(self._mon, self._channel)
        except OSError as e:
            raise ModuleError(f"capture: {e}")
        self._iface, self._error = iface, None
        self._collector = Collector()
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        t = self._thread
        if t is not None:
            t.join(timeout=3)
        self._thread = None
        if self._mon is not None:
            radio.monitor_down(self._mon)
            self._mon = None
        if self._iface:
            radio.link_up(self._iface)

    def running(self):
        return self._thread is not None and self._thread.is_alive()

    def status(self):
        caps = self._collector.captures
        return {"running": self.running(), "channel": self._channel,
                "iface": self._iface,
                "handshakes": sum(c["kind"] == "handshake" for c in caps),
                "pmkids": sum(c["kind"] == "pmkid" for c in caps),
                "file": self._path(), "error": self._error}

    def captures(self):
        return list(self._collector.captures)

    # --- internals -----------------------------------------------------

    def _path(self):
        return os.path.join(self.core.state_dir, "captures", "wifi.22000")

    def _run(self):
        try:
            sock = sniff.open_monitor(self._mon)
        except OSError as e:
            self._error = str(e)
            return
        try:
            while not self._stop.is_set():
                for f in sniff.frames(sock, seconds=0.5,
                                      stop=self._stop.is_set):
                    before = len(self._collector.captures)
                    self._collector.feed(f)
                    for cap in self._collector.captures[before:]:
                        self._save(cap)
        finally:
            sock.close()

    def _save(self, cap):
        path = self._path()
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "a") as fh:
                fh.write(cap["line"] + "\n")
        except OSError as e:
            self._error = str(e)
        self.core.log_event(event="capture", kind=cap["kind"], ap=cap["ap"],
                            sta=cap["sta"], essid=cap["essid"],
                            hash=cap["hash"])
