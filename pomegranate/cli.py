# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""pomctl — the command-line client for pomegranated.

A thin client of the core API (see api.py): it sends one request and prints the
reply, as a small table for people or as one line of JSON with ``--json`` for
scripts. ``python -m pomegranate.cli ...``, or the ``pomctl`` shim in bin/.
"""
import argparse
import json
import os
import sys

from .api import Client, HTTPClient, parse_http, sock_path


def _print_interfaces(ifaces):
    width = max((len(i["name"]) for i in ifaces), default=5)
    print(f"{'IFACE':<{width}}  {'KIND':<8}  {'ROLE':<10}  STATE  ADDRESSES")
    for i in ifaces:
        print(f"{i['name']:<{width}}  {i['kind']:<8}  {i['role']:<10}  "
              f"{'up' if i['up'] else 'down':<5}  "
              f"{', '.join(i['addrs']) or '-'}")


def _print_scope(scope):
    for listname in ("allow", "deny"):
        flat = [(k, v) for k, vs in scope.get(listname, {}).items() for v in vs]
        if flat:
            print(f"  {listname}:")
            for k, v in flat:
                print(f"    {k:<8} {v}")
        else:
            print(f"  {listname}: (empty)")


def _print_engagement(resp, scope_only=False):
    e = resp.get("engagement")
    if not e:
        print("no active engagement")
        return
    if not scope_only:
        print(f"engagement {e['id']}")
        print(f"  name          {e['name']}")
        print(f"  operator      {e['operator'] or '-'}")
        print(f"  client        {e['client'] or '-'}")
        print(f"  authorization {e['authorization'] or '(none)'}")
        print(f"  opened        {e['opened']}")
        print(f"  ends          {e['ends'] or '(open)'}")
        ct = resp.get("can_transmit")
        if ct is not None:
            print(f"  can transmit  {'yes' if ct else 'no'} — "
                  f"{resp.get('reason', '')}")
    _print_scope(e["scope"])


def _print(cmd, resp):
    if cmd == "status":
        print(f"pomegranated {resp['version']}  pid {resp['pid']}  "
              f"up {resp['uptime']:.0f}s  {resp['sock']}")
    elif cmd in ("interfaces", "if"):
        _print_interfaces(resp["interfaces"])
    elif cmd == "set-role":
        applied = resp.get("applied") or {}
        note = f"  (link {applied['action']})" if applied.get("ok") else ""
        print(f"{resp['iface']} -> {resp['role']}{note}")
    elif cmd in ("engagement", "engagement-open", "scope"):
        _print_engagement(resp, scope_only=(cmd == "scope"))
    elif cmd == "engagement-close":
        print(f"closed {resp.get('closed') or '(none)'}")
    elif cmd == "terms":
        print(resp.get("terms", ""), end="")
        print(f"(terms version {resp.get('terms_version')})")
    elif cmd in ("affirm", "setup"):
        if cmd == "setup":
            _print_engagement(resp)
        a = resp.get("affirmation") or {}
        print(f"authorization affirmed by {a.get('operator') or '(unnamed)'} "
              f"at {a.get('at')} (terms v{a.get('terms_version')})")
        if cmd == "setup":
            print(f"transmit: {'yes' if resp.get('can_transmit') else 'no'} "
                  f"({resp.get('reason')})")
    elif cmd in ("scope-add", "scope-rm"):
        _print_scope(resp["scope"])
    elif cmd == "scope-check":
        print(f"{'IN SCOPE' if resp['in_scope'] else 'OUT OF SCOPE'}: "
              f"{resp['reason']}")
    elif cmd == "token":
        print(resp["token"])
    elif cmd == "firewall":
        state = ("applied" if resp.get("applied") else
                 ("available, not applied" if resp.get("available")
                  else "unavailable (nft not found)"))
        print(f"firewall: {state}")
        if resp.get("error"):
            print(f"  error: {resp['error']}")
        for z in ("mgmt", "uplink", "clients", "target"):
            members = resp.get("zones", {}).get(z) or []
            print(f"  {z:<8} {', '.join(members) or '-'}")
    elif cmd == "uplink":
        avail = "" if resp.get("available") else " (ip not found)"
        print(f"uplink: forwarding "
              f"{'on' if resp.get('forward') else 'off'}{avail}")
        active = resp.get("active")
        ups = resp.get("uplinks") or []
        for u in ups:
            mark = "*" if u["name"] == active else " "
            state = "up" if u["live"] else "down"
            print(f"  {mark} {u['name']:<10} {u['kind']:<8} {state:<4}  "
                  f"metric {u['metric']}")
        if not ups:
            print("  (no uplink interfaces)")
        sel = resp.get("selected")
        if sel and sel != active:
            print(f"  kernel egress now: {sel}")
    elif cmd in ("location", "set-location"):
        p = resp.get("position")
        if not p:
            print("position: none (no GNSS fix, no manual site set)")
        else:
            alt = f"  alt {p['alt']} m" if p.get("alt") is not None else ""
            label = f"  [{p['label']}]" if p.get("label") else ""
            print(f"position: {p['lat']:.6f}, {p['lon']:.6f}  "
                  f"({p.get('source', '?')}){alt}{label}")
        if cmd == "location" and not resp.get("gnss"):
            print("  (modem GNSS not available; set a manual fix with "
                  "set-location)")
    elif cmd == "wigle":
        print(resp.get("csv", ""), end="")
    elif cmd == "pool":
        pl = resp.get("pool", [])
        if not pl:
            print("probe pool: (no probed SSIDs seen)")
        for e in pl:
            clients = f"   [{', '.join(e['clients'])}]" if e.get("clients") else ""
            print(f"  {e['count']:>3}  {e['ssid']}{clients}")
    elif cmd == "ble":
        st = resp.get("status") or {}
        avail = "" if st.get("available") else " (no BT adapter in this image)"
        print(f"ble: {st.get('devices', 0)} devices{avail}")
        for dv in resp.get("devices", []):
            rssi = f"  {dv['rssi']} dBm" if dv.get("rssi") is not None else ""
            mfg = f"  mfg {dv['mfg']['company']:#06x}" if dv.get("mfg") else ""
            print(f"  {dv['addr']}  {dv.get('name') or '?'}{rssi}{mfg}")
    elif cmd == "plugins":
        print(f"plugins dir: {resp.get('dir')}")
        for p in resp.get("loaded", []):
            reg = ", ".join(p.get("registered") or []) or "(registered nothing)"
            print(f"  loaded {p['file']}  -> {reg}")
        for e in resp.get("errors", []):
            print(f"  ERROR  {e['file']}: {e['error']}")
        if not resp.get("loaded") and not resp.get("errors"):
            print("  (no plugins)")
    elif cmd == "capture":
        st = resp.get("status", {})
        print(f"capture: {'running' if st.get('running') else 'stopped'}"
              + (f" (ch {st['channel']})" if st.get("channel") else "")
              + f"  handshakes {st.get('handshakes', 0)}  "
              f"pmkids {st.get('pmkids', 0)}")
        if st.get("file"):
            print(f"  file: {st['file']}")
        for cap in resp.get("captures", []):
            print(f"  {cap['kind']:<9} {cap['ap']} <- {cap['sta']}  "
                  f"{cap.get('essid') or '?'}  {cap['hash'][:12]}")
    elif cmd == "portal":
        st = resp.get("status", {})
        print(f"portal: {'running' if st.get('running') else 'stopped'}"
              + (f"  {st['url']}" if st.get("url") else "")
              + f"  dns {'on' if st.get('dns') else 'off'}"
              + f"  captures {st.get('captures', 0)}")
        if st.get("file"):
            print(f"  file: {st['file']}")
        for cred in resp.get("captures", []):
            print(f"  {cred['ts']}  {cred['client']}  "
                  f"{cred.get('username') or '?'}  {cred['hash'][:12]}")
    elif cmd == "datawall":
        st = resp.get("status", {})
        cnt = st.get("counts", {})
        print(f"datawall: {'running' if st.get('running') else 'stopped'}"
              + (f"  on {st['iface']}" if st.get("iface") else "")
              + f"  {st.get('total', 0)} observations"
              + f"  ({cnt.get('dns', 0)} dns, {cnt.get('http', 0)} http, "
              + f"{cnt.get('tls', 0)} tls)"
              + f"  from {st.get('clients', 0)} clients")
        if st.get("file"):
            print(f"  file: {st['file']}")
        if st.get("pcap"):
            print(f"  pcap: {st.get('pcap_packets', 0)} frames"
                  + (f" -> {st['pcap_file']}" if st.get("pcap_file") else " (armed)"))
        for o in resp.get("recent", []):
            where = o.get("url") or o.get("host") or o.get("server") or "?"
            extra = "  [cookie]" if o.get("cookie") else ""
            print(f"  {o.get('ts', '')}  {o.get('client', '?')}  "
                  f"{o.get('kind', '?'):4} {where}{extra}")
    elif cmd == "clientscan":
        st = resp.get("status", {})
        pr = st.get("progress", {})
        print(f"clientscan: {'running' if st.get('running') else 'idle'}"
              + f"  {pr.get('done', 0)}/{pr.get('total', 0)} targets"
              + f"  ports {len(st.get('ports', []))}")
        if st.get("file"):
            print(f"  file: {st['file']}")
        for r in st.get("results", []):
            if r.get("state") == "refused":
                print(f"  {r['ip']:<15} refused ({r.get('reason', 'out of scope')})")
            else:
                op = r.get("open", [])
                if op:
                    svc = ", ".join(f"{o['port']}" + (f"/{o['service']}" if o.get("service") else "") for o in op)
                    print(f"  {r['ip']:<15} open: {svc}")
                else:
                    print(f"  {r['ip']:<15} no open ports")
    elif cmd == "tracker":
        st = resp.get("status", {})
        bar = ""
        if st.get("strength") is not None:
            filled = st["strength"] // 10
            bar = "[" + "#" * filled + "-" * (10 - filled) + "]"
        print(f"tracker: {'running' if st.get('running') else 'stopped'}"
              + (f"  target {st['target']}" if st.get("target") else "")
              + (f"  ch{st['channel']}" if st.get("channel") else ""))
        if st.get("samples"):
            print(f"  signal {st.get('last')} dBm  (smoothed {st.get('smoothed')})"
                  f"  {bar} {st.get('strength')}%  {st.get('trend', '—')}")
            print(f"  min {st.get('min')}  max {st.get('max')}  "
                  f"samples {st.get('samples')}  last seen {st.get('last_seen')}")
        else:
            print("  no samples yet"
                  + ("" if st.get("running") else " (start it to track)"))
    elif cmd == "dhcp":
        st = resp.get("status", {})
        print(f"dhcp: {'running' if st.get('running') else 'stopped'}"
              + (f"  {st['ip']}" if st.get("ip") else "")
              + (f"  pool {st['pool']}" if st.get("pool") else "")
              + f"  lease {st.get('lease', 0)}s  leases {st.get('count', 0)}")
        if st.get("dns"):
            print(f"  dns: {', '.join(st['dns'])}")
        for ls in resp.get("leases", []):
            print(f"  {ls['ip']:<15} {ls['mac']}  expires in {ls['expires_in']}s")
    elif cmd == "eviltwin":
        st = resp.get("status", {})
        print(f"eviltwin: {'running' if st.get('running') else 'stopped'}"
              + (f"  {st['ssid']}" if st.get("ssid") else "")
              + (f"  ch{st['channel']}" if st.get("channel") else "")
              + f"  {st.get('eap', '?')}  captures {st.get('captures', 0)}")
        if st.get("file"):
            print(f"  file: {st['file']}")
        if st.get("error"):
            print(f"  note: {st['error']}")
        for cred in resp.get("captures", []):
            flag = "cert NOT validated" if cred.get("validated_cert") is False \
                else ""
            print(f"  {cred['ts']}  {cred.get('username') or '?'}  "
                  f"{cred['hash'][:12]}  {flag}")
    elif cmd == "downgrade":
        aps = resp.get("access_points", [])
        print(f"downgrade: {resp.get('count', 0)} of {len(aps)} networks are "
              f"WPA3 transition-mode (downgrade-susceptible)")
        for a in aps:
            mark = ("  <-- DOWNGRADABLE (WPA2+WPA3 transition)"
                    if a.get("transition") else "")
            print(f"  {a['bssid']}  {(a.get('ssid') or '<hidden>'):<20} "
                  f"{(a.get('suite') or a.get('security') or '?'):<16} "
                  f"mfp={a.get('mfp') or '?':<8} "
                  f"akm={','.join(a.get('akms') or []) or '?'}{mark}")
    elif cmd == "apwatch":
        st = resp.get("status", {})
        print(f"apwatch: {'watching' if st.get('watching') else 'stopped'}"
              + f"  swept {st.get('sweeps', 0)}x"
              + f"  {st.get('access_points', 0)} APs"
              + f"  findings {st.get('findings', 0)}")
        fnd = resp.get("findings", [])
        if not fnd:
            print("  no evil-twin / rogue access points detected")
        for f in fnd:
            print(f"  [{f['severity'].upper():<6}] {f['kind']:<14} "
                  f"{f.get('ssid') or '<hidden>'}")
            print(f"           {f.get('detail', '')}")
            print(f"           bssids: {', '.join(f.get('bssids', []))}")
    elif cmd == "deauthwatch":
        st = resp.get("status", {})
        print(f"deauthwatch: {'watching' if st.get('watching') else 'stopped'}"
              + f"  swept {st.get('sweeps', 0)}x"
              + f"  {st.get('deauth_bss', 0)} BSS with deauths"
              + f"  floods {st.get('findings', 0)}")
        fnd = resp.get("findings", [])
        if not fnd:
            print("  no deauthentication floods detected")
        for f in fnd:
            print(f"  [{f['severity'].upper():<6}] {f['kind']:<13} "
                  f"{f.get('bssid') or '?'}")
            print(f"           {f.get('detail', '')}")
            srcs = ", ".join(f.get("sources", []))
            if srcs:
                print(f"           sources: {srcs}")
    elif cmd == "mana":
        st = resp.get("status", {})
        print(f"mana: {'running' if st.get('running') else 'stopped'}"
              + f"  ch {st.get('channel')}"
              + f"  beaconing {st.get('count', 0)} SSIDs "
              + f"(from the {st.get('source')})"
              + f"  clients {len(st.get('clients', []))}")
        for b in st.get("beaconing", []):
            print(f"  {b['bssid']}  {b['ssid']}")
        for c in st.get("clients", []):
            print(f"  client {c['client']} -> {c.get('ssid')}")
        if st.get("refused"):
            print(f"  refused (out of scope): {', '.join(st['refused'])}")
        if st.get("error"):
            print(f"  error: {st['error']}")
    elif cmd == "manawatch":
        st = resp.get("status", {})
        print(f"manawatch: {'watching' if st.get('watching') else 'stopped'}"
              + f"  swept {st.get('sweeps', 0)}x"
              + f"  {st.get('access_points', 0)} APs"
              + f"  findings {st.get('findings', 0)}")
        fnd = resp.get("findings", [])
        if not fnd:
            print("  no Karma/MANA responder detected")
        for f in fnd:
            print(f"  [{f['severity'].upper():<6}] {f['kind']:<14} "
                  f"OUI {f.get('oui')}  {f.get('count')} SSIDs")
            print(f"           {f.get('detail', '')}")
    elif cmd == "modules":
        print(f"{'MODULE':<12} {'SIDE':<6} {'TX':<4} RUNNING")
        for m in resp["modules"]:
            print(f"{m['name']:<12} {m['side']:<6} "
                  f"{'yes' if m['transmits'] else 'no':<4} "
                  f"{'yes' if m['running'] else 'no'}")
    elif cmd == "module":
        m = resp["module"]
        print(f"{m['name']}: {'running' if m['running'] else 'stopped'}  "
              f"side={m['side']}  transmits={'yes' if m['transmits'] else 'no'}")
        st = m.get("status") or {}
        if st:
            print("  " + "  ".join(f"{k}={v}" for k, v in st.items()
                                   if k != "channels"))
    elif cmd == "bridge":
        st = resp.get("status", {})
        if st.get("up"):
            vm = f"  victim {st['victim_mac']}" if st.get("victim_mac") else ""
            print(f"bridge {st.get('bridge')}: {st.get('wall')} <-> "
                  f"{st.get('victim')}  net {st.get('net')}  "
                  f"EAPOL {'fwd' if st.get('eapol_forwarded') else 'blocked'}{vm}")
        else:
            print(f"bridge: down  (wall={st.get('wall')} victim={st.get('victim')}"
                  f" net={st.get('net')})")
    elif cmd == "wired":
        st = resp.get("status", {})
        line = "listening" if st.get("listening") else "stopped"
        if st.get("iface"):
            line += f"  iface={st['iface']}"
        if st.get("error"):
            line += f"  error={st['error']}"
        print(f"wired: {line}")
        nbs = resp.get("neighbours", [])
        print(f"  neighbours ({len(nbs)}):")
        for nb in nbs:
            nv = f"  vlan {nb['native_vlan']}" if nb.get("native_vlan") else ""
            mgmt = ("  " + ",".join(nb["mgmt"])) if nb.get("mgmt") else ""
            print(f"    [{nb['proto']}] {nb.get('device') or nb.get('src')}  "
                  f"port {nb.get('port') or '?'}  "
                  f"{nb.get('platform') or ''}{nv}{mgmt}")
        vls = resp.get("vlans", [])
        print(f"  vlans ({len(vls)}): "
              + ", ".join(f"{v['vid']}({'/'.join(v['sources'])})" for v in vls))
        net = resp.get("network")
        if net:
            gw = ",".join(net.get("routers") or []) or "?"
            dns = ",".join(net.get("dns") or []) or "?"
            dom = f"  domain {net['domain']}" if net.get("domain") else ""
            print(f"  network: offered {net.get('offered_ip') or '?'}  "
                  f"mask {net.get('subnet') or '?'}  gw {gw}  dns {dns}{dom}  "
                  f"server {net.get('server_id') or net.get('server_ip') or '?'}")
        hosts = resp.get("hosts", [])
        print(f"  hosts ({len(hosts)}):")
        for h in hosts[:20]:
            print(f"    {h['mac']}  {', '.join(h.get('ips') or []) or '-'}")
    elif cmd == "recon":
        st = resp.get("status", {})
        line = "scanning" if st.get("scanning") else "stopped"
        if st.get("channel"):
            line += f" (ch {st['channel']})"
        if st.get("audit"):
            line += f"  audit={st['audit']}"
        if st.get("error"):
            line += f"  error={st['error']}"
        print(f"recon: {line}")
        aps = resp.get("access_points", [])
        print(f"  access points ({len(aps)}):")
        for a in aps:
            print(f"    {a['bssid']}  {(a.get('ssid') or '<hidden>'):<24} "
                  f"ch{a.get('channel') or '?'}/{a.get('band') or '?'}  "
                  f"{(a.get('security') or '?'):<5}  {a.get('signal')} dBm  "
                  f"x{a.get('beacons')}")
        sts = resp.get("stations", [])
        print(f"  stations ({len(sts)}):")
        for s in sts:
            tail = []
            if s.get("name"):
                tail.append(s["name"])
            if s.get("associated"):
                tail.append("-> " + s["associated"])
            if s.get("probes"):
                tail.append("probes: " + ",".join(s["probes"]))
            print(f"    {s['mac']}  {' '.join(tail)}")
    elif cmd == "log":
        for row in resp["log"]:
            extra = {k: v for k, v in row.items()
                     if k not in ("ts", "mono", "pos", "event")}
            tail = ("  " + json.dumps(extra)) if extra else ""
            print(f"{row.get('ts', '')}  {row.get('event', '?')}{tail}")
    elif cmd == "report":
        print(resp.get("markdown", ""), end="")
    elif cmd == "deliver":
        print(f"delivered: HTTP {resp.get('status')} "
              f"({resp.get('bytes')} bytes)")
    elif cmd in ("campaigns", "campaign-start", "campaign-stop"):
        st = resp.get("status") or {}
        line = f"campaign: {st.get('state', 'idle')}"
        if st.get("name"):
            line += f"  '{st['name']}' ({st.get('phase')})"
        print(line)
        for t in resp.get("templates", []):
            print(f"  {t['name']:<12} {t['description']}")
    elif cmd in ("payloads", "payload-run", "payload-stop"):
        st = resp.get("status") or {}
        line = f"payload: {st.get('state', 'idle')}"
        if st.get("name"):
            line += f"  '{st['name']}' ({st.get('phase')})"
        print(line)
        for p in resp.get("payloads", []):
            print(f"  {p}")
    elif cmd in ("c2", "c2-enroll", "c2-unenroll"):
        st = resp.get("status") or resp
        print(f"c2: {'enrolled' if st.get('enrolled') else 'not enrolled'}"
              + (f"  {st.get('device')} -> {st.get('url')}"
                 if st.get("enrolled") else ""))
        if st.get("last_checkin"):
            print(f"  last check-in {st['last_checkin']:.0f}  "
                  f"tasks run {st.get('tasks_run', 0)}")
        if st.get("last_error"):
            print(f"  last error: {st['last_error']}")


def _request(args):
    c = args.cmd
    if c in ("interfaces", "if"):
        return "interfaces", {}
    if c == "set-role":
        return "set-role", {"iface": args.iface, "role": args.role}
    if c == "engagement":
        return "engagement", {}
    if c == "engagement-open":
        return "engagement.open", {
            "name": args.name, "operator": args.operator,
            "client": args.client, "authorization": args.authz,
            "ends": args.ends}
    if c == "engagement-close":
        return "engagement.close", {}
    if c == "terms":
        return "engagement.terms", {}
    if c == "affirm":
        return "engagement.affirm", {"operator": args.operator,
                                     "accept": args.accept}
    if c == "setup":
        allow = [{"kind": k, "value": v} for k, v in (args.allow or [])]
        deny = [{"kind": k, "value": v} for k, v in (args.deny or [])]
        return "engagement.setup", {
            "name": args.name, "operator": args.operator,
            "client": args.client, "authorization": args.authz,
            "ends": args.ends, "accept": args.accept,
            "allow": allow, "deny": deny}
    if c == "scope":
        return "engagement", {}
    if c == "scope-add":
        return "scope.add", {"list": args.list, "kind": args.kind,
                             "value": args.value}
    if c == "scope-rm":
        return "scope.remove", {"list": args.list, "kind": args.kind,
                                "value": args.value}
    if c == "scope-check":
        return "scope.check", {"kind": args.kind, "value": args.value}
    if c == "log":
        return "engagement.log", {"limit": args.n}
    if c == "report":
        return "engagement.report", {}
    if c == "deliver":
        return "engagement.deliver", {"url": args.url, "format": args.format,
                                      "header": args.header}
    if c == "campaigns":
        return "campaigns", {}
    if c == "campaign-start":
        return "campaign.start", {"name": args.name, "duration": args.duration,
                                  "deliver": args.deliver}
    if c == "campaign-stop":
        return "campaign.stop", {}
    if c == "payloads":
        return "payloads", {}
    if c == "payload-run":
        if getattr(args, "file", None):
            try:
                with open(args.file) as f:
                    text = f.read()
            except OSError as e:
                sys.exit(f"cannot read payload file: {e}")
            return "payload.run", {"text": text, "name": args.name or "file"}
        return "payload.run", {"name": args.name}
    if c == "payload-stop":
        return "payload.stop", {}
    if c == "c2":
        return "c2", {}
    if c == "c2-enroll":
        return "c2.enroll", {"url": args.url, "device": args.device,
                             "secret": args.secret, "interval": args.interval}
    if c == "c2-unenroll":
        return "c2.unenroll", {}
    if c == "token":
        return "token", {}
    if c == "firewall":
        return "firewall", {}
    if c == "uplink":
        return "uplink", {}
    if c == "location":
        return "location", {}
    if c == "set-location":
        return "set-location", {"lat": args.lat, "lon": args.lon,
                                "alt": args.alt, "label": args.label,
                                "clear": args.clear}
    if c == "wigle":
        return "wigle", {}
    if c == "pool":
        return "pool", {}
    if c == "ble":
        return "ble", {}
    if c == "plugins":
        return "plugins", {}
    if c == "modules":
        return "modules", {}
    if c == "recon":
        return "recon", {}
    if c == "wired":
        return "wired", {}
    if c == "bridge":
        return "bridge", {}
    if c == "capture":
        return "capture", {}
    if c == "portal":
        return "portal", {}
    if c == "datawall":
        return "datawall", {}
    if c == "clientscan":
        return "clientscan", {}
    if c == "tracker":
        return "tracker", {}
    if c == "dhcp":
        return "dhcp", {}
    if c == "eviltwin":
        return "eviltwin", {}
    if c == "mana":
        return "mana", {}
    if c == "manawatch":
        return "manawatch", {}
    if c == "downgrade":
        return "downgrade", {}
    if c == "apwatch":
        return "apwatch", {}
    if c == "deauthwatch":
        return "deauthwatch", {}
    if c == "module":
        kw = {"name": args.name}
        if args.action == "configure":
            if args.channels:
                kw["channels"] = [int(x) for x in args.channels.split(",")]
            if args.dwell is not None:
                kw["dwell"] = args.dwell
            if args.ssid is not None:
                kw["ssid"] = args.ssid
            if args.channel is not None:
                kw["channel"] = args.channel
            if args.security is not None:
                kw["security"] = args.security
            if args.psk is not None:
                kw["psk"] = args.psk
            if args.bssid is not None:
                kw["bssid"] = args.bssid
            if args.client is not None:
                kw["client"] = args.client
            if args.count is not None:
                kw["count"] = args.count
            if args.interval is not None:
                kw["interval"] = args.interval
            if args.address is not None:
                kw["address"] = args.address
            if args.title is not None:
                kw["title"] = args.title
            if args.message is not None:
                kw["message"] = args.message
            if args.template is not None:
                kw["template"] = args.template
            if args.target is not None:
                kw["target"] = args.target
            if args.targets is not None:
                kw["targets"] = args.targets
            if args.ports is not None:
                kw["ports"] = args.ports
            if args.timeout is not None:
                kw["timeout"] = args.timeout
            if args.pcap is not None:
                kw["pcap"] = args.pcap
            if args.pool_start is not None:
                kw["pool_start"] = args.pool_start
            if args.pool_end is not None:
                kw["pool_end"] = args.pool_end
            if args.dns is not None:
                kw["dns"] = args.dns
            if args.lease is not None:
                kw["lease"] = args.lease
            if args.eap is not None:
                kw["eap"] = args.eap
            if args.wall is not None:
                kw["wall"] = args.wall
            if args.victim is not None:
                kw["victim"] = args.victim
            if args.bridge is not None:
                kw["bridge"] = args.bridge
            if args.net is not None:
                kw["net"] = args.net
            if args.ssids is not None:
                kw["ssids"] = args.ssids
            if args.limit is not None:
                kw["limit"] = args.limit
            if args.threshold is not None:
                kw["threshold"] = args.threshold
        return f"module.{args.action}", kw
    return "status", {}


def _build_parser():
    ap = argparse.ArgumentParser(prog="pomctl",
                                 description="talk to pomegranated")
    ap.add_argument("--sock", default=sock_path(), help="API socket path")
    ap.add_argument("--http", metavar="HOST[:PORT]",
                    help="use the HTTP transport at HOST[:PORT] (the management "
                         "interface) instead of the Unix socket")
    ap.add_argument("--token", default=os.environ.get("POMEGRANATE_TOKEN"),
                    help="API token for state-changing calls over HTTP "
                         "($POMEGRANATE_TOKEN)")
    ap.add_argument("--json", action="store_true",
                    help="print the raw reply as one line of JSON")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="is the service up, and what version")
    sub.add_parser("token", help="print the API token (over the local socket)")
    fw = sub.add_parser("firewall", help="the firewall zones and their status")
    fw.add_argument("--ruleset", action="store_true",
                    help="print the nftables ruleset instead of the summary")
    sub.add_parser("uplink",
                   help="the uplinks, their preference, and the routing")
    sub.add_parser("location", help="the device's current position")
    sl = sub.add_parser("set-location",
                        help="set or clear the manual site position")
    sl.add_argument("--lat", type=float, help="latitude (-90..90)")
    sl.add_argument("--lon", type=float, help="longitude (-180..180)")
    sl.add_argument("--alt", type=float, default=None, help="altitude, metres")
    sl.add_argument("--label", default=None, help="a name for the site")
    sl.add_argument("--clear", action="store_true",
                    help="clear the manual position")
    sub.add_parser("wigle", help="export the recon survey as WiGLE CSV")
    sub.add_parser("modules", help="the modules and what each is")
    sub.add_parser("pool", help="the probe/SSID pool (networks clients want)")
    sub.add_parser("ble", help="the BLE devices seen (Bluetooth recon)")
    sub.add_parser("plugins", help="the drop-in modules loaded at startup")
    sub.add_parser("recon", help="the live recon picture (APs and stations)")
    sub.add_parser("wired", help="the wired recon picture (neighbours and VLANs)")
    sub.add_parser("capture", help="captured handshakes and PMKIDs (hashcat 22000)")
    sub.add_parser("portal", help="the captive/evil portal and its captures")
    sub.add_parser("datawall",
                   help="the data wall: landed clients' cleartext (DNS/HTTP/TLS)")
    sub.add_parser("clientscan",
                   help="active client recon: a TCP connect scan of landed clients")
    sub.add_parser("tracker",
                   help="signal tracker: a target's RSSI over time, to locate it")
    sub.add_parser("dhcp", help="the DHCP server for the rogue AP's clients")
    sub.add_parser("eviltwin",
                   help="the enterprise (802.1X/EAP) evil twin and its captures")
    sub.add_parser("mana",
                   help="red: the MANA pool-beacon (SSIDs beaconed, clients)")
    sub.add_parser("manawatch",
                   help="blue: detected Karma/MANA responders (one device, many SSIDs)")
    sub.add_parser("downgrade",
                   help="WPA3 transition-mode (downgrade-susceptible) networks")
    sub.add_parser("apwatch",
                   help="blue: detected evil-twin / rogue access points")
    sub.add_parser("deauthwatch",
                   help="blue: detected deauthentication / disassociation floods")
    md = sub.add_parser("module", help="start/stop/status/configure a module")
    md.add_argument("action",
                    choices=["start", "stop", "status", "configure"])
    md.add_argument("name")
    md.add_argument("--channels",
                    help="configure (recon): channels to sweep, comma-separated")
    md.add_argument("--dwell", type=float,
                    help="configure (recon): seconds to dwell per channel")
    md.add_argument("--ssid", help="configure (rogue-ap): the SSID to raise")
    md.add_argument("--channel", type=int,
                    help="configure (rogue-ap): the channel")
    md.add_argument("--security", choices=["open", "wpa2"],
                    help="configure (rogue-ap): open or wpa2")
    md.add_argument("--psk", help="configure (rogue-ap): the WPA2 passphrase")
    md.add_argument("--bssid", help="configure (deauth): the target BSSID")
    md.add_argument("--client",
                    help="configure (deauth): one client's MAC (else broadcast)")
    md.add_argument("--count", type=int,
                    help="configure (deauth): frames to send (0 = until stopped)")
    md.add_argument("--interval", type=float,
                    help="configure (deauth): seconds between frames; "
                         "(apwatch, deauthwatch): seconds between sweeps")
    md.add_argument("--address",
                    help="configure (portal/dhcp): the gateway IP/CIDR on the "
                         "AP iface")
    md.add_argument("--title", help="configure (portal): the sign-in page title")
    md.add_argument("--message",
                    help="configure (portal): the sign-in page message")
    md.add_argument("--template",
                    choices=["signin", "email", "voucher", "update", "terms"],
                    help="configure (portal): the sign-in page template")
    md.add_argument("--target",
                    help="configure (tracker): the BSSID or client MAC to track")
    md.add_argument("--targets",
                    help="configure (clientscan): client IPs to scan, comma-separated")
    md.add_argument("--ports",
                    help="configure (clientscan): ports to scan, comma-separated")
    md.add_argument("--timeout", type=float,
                    help="configure (clientscan): per-port connect timeout (s)")
    md.add_argument("--pcap",
                    help="configure (datawall): tee raw frames to a .pcap "
                         "(on/off)")
    md.add_argument("--pool-start", dest="pool_start",
                    help="configure (dhcp): first address to hand out")
    md.add_argument("--pool-end", dest="pool_end",
                    help="configure (dhcp): last address to hand out")
    md.add_argument("--dns",
                    help="configure (dhcp): DNS server(s) to hand out, "
                         "comma-separated (default: the gateway)")
    md.add_argument("--lease", type=int,
                    help="configure (dhcp): lease time in seconds")
    md.add_argument("--eap",
                    choices=["peap-mschapv2", "ttls-mschapv2", "mschapv2"],
                    help="configure (eviltwin): the EAP method to offer")
    md.add_argument("--wall",
                    help="configure (inline-bridge): the wall-side Ethernet port")
    md.add_argument("--victim",
                    help="configure (inline-bridge): the victim-side Ethernet port")
    md.add_argument("--bridge",
                    help="configure (inline-bridge): the bridge name")
    md.add_argument("--net",
                    help="configure (inline-bridge): the target network (scope)")
    md.add_argument("--ssids",
                    help="configure (mana): SSIDs to beacon, comma-separated "
                         "(default: recon's probe pool)")
    md.add_argument("--limit", type=int,
                    help="configure (mana): most SSIDs to beacon at once")
    md.add_argument("--threshold", type=int,
                    help="configure (manawatch): distinct SSIDs from one OUI "
                         "that read as a MANA responder")
    sub.add_parser("bridge", help="the inline bridge (802.1X / NAC-bypass)")
    sub.add_parser("interfaces", aliases=["if"],
                   help="the interfaces and their roles")
    sr = sub.add_parser("set-role", help="assign a role to an interface")
    sr.add_argument("iface")
    sr.add_argument("role")

    sub.add_parser("engagement", help="show the active engagement")
    eo = sub.add_parser("engagement-open", help="open an engagement")
    eo.add_argument("--name", required=True)
    eo.add_argument("--operator", default="")
    eo.add_argument("--client", default="")
    eo.add_argument("--authz", default="", help="authorization reference")
    eo.add_argument("--ends", default=None,
                    help="end time, ISO-8601 (e.g. 2026-12-01T17:00+00:00)")
    sub.add_parser("engagement-close", help="close the active engagement")
    sub.add_parser("terms", help="show the authorization terms to affirm")
    af = sub.add_parser("affirm",
                        help="affirm the authorization terms for the engagement")
    af.add_argument("--operator", default="")
    af.add_argument("--accept", action="store_true",
                    help="accept the terms (required to affirm)")
    su = sub.add_parser(
        "setup",
        help="first run: affirm the terms and open a scoped engagement")
    su.add_argument("--name", required=True)
    su.add_argument("--operator", default="")
    su.add_argument("--client", default="")
    su.add_argument("--authz", default="", help="authorization reference")
    su.add_argument("--ends", default=None, help="end time, ISO-8601")
    su.add_argument("--accept", action="store_true",
                    help="accept the authorization terms (required)")
    su.add_argument("--allow", nargs=2, metavar=("KIND", "VALUE"),
                    action="append",
                    help="seed an allow-scope rule (repeatable), e.g. ssid Acme-*")
    su.add_argument("--deny", nargs=2, metavar=("KIND", "VALUE"),
                    action="append",
                    help="seed a deny-scope rule (repeatable)")
    sub.add_parser("scope", help="show the active engagement's scope")
    for name, verb in (("scope-add", "add"), ("scope-rm", "remove")):
        sp = sub.add_parser(name, help=f"{verb} a scope rule")
        sp.add_argument("list", choices=["allow", "deny"])
        sp.add_argument("kind",
                        choices=["ssid", "bssid", "client", "net", "channel"])
        sp.add_argument("value")
    sc = sub.add_parser("scope-check", help="is a subject in scope?")
    sc.add_argument("kind",
                    choices=["ssid", "bssid", "client", "net", "channel"])
    sc.add_argument("value")
    lg = sub.add_parser("log", help="the engagement log")
    lg.add_argument("-n", type=int, default=None, dest="n",
                    help="show only the last N entries")
    sub.add_parser("report",
                   help="build the engagement report (Markdown, from the log)")
    dl = sub.add_parser("deliver",
                        help="POST the engagement report to a URL (your collector)")
    dl.add_argument("--url", required=True, help="https://... intake endpoint")
    dl.add_argument("--format", choices=["markdown", "json"], default="markdown",
                    help="report body format (default markdown)")
    dl.add_argument("--header", default=None,
                    help="an extra request header 'Name: value' (e.g. auth)")
    sub.add_parser("campaigns", help="list campaign templates and the run state")
    cs = sub.add_parser("campaign-start", help="start a templated campaign")
    cs.add_argument("name", help="the template (see 'campaigns')")
    cs.add_argument("--duration", type=int, default=None,
                    help="seconds to run before reporting (default: the template's)")
    cs.add_argument("--deliver", default=None,
                    help="a collector URL to POST the report to at the end")
    sub.add_parser("campaign-stop", help="end the running campaign's dwell early")
    sub.add_parser("payloads", help="list on-device payloads and the run state")
    pr = sub.add_parser("payload-run", help="run a payload (by name, or --file)")
    pr.add_argument("name", nargs="?", help="a payload in the device's payloads dir")
    pr.add_argument("--file", help="read and run a local payload file instead")
    sub.add_parser("payload-stop", help="stop the running payload")
    sub.add_parser("c2", help="the C2 enrolment and check-in state")
    ce = sub.add_parser("c2-enroll", help="enrol with a self-hosted C2 server")
    ce.add_argument("--url", required=True, help="the C2 check-in URL (https://...)")
    ce.add_argument("--device", default=None, help="this device's id")
    ce.add_argument("--secret", default=None, help="the enrolment secret")
    ce.add_argument("--interval", type=int, default=60, help="check-in seconds")
    sub.add_parser("c2-unenroll", help="stop checking in to the C2")
    return ap


def main(argv=None):
    args = _build_parser().parse_args(argv)
    op, kwargs = _request(args)
    if args.http:
        host, port = parse_http(args.http)
        client, where = HTTPClient(host, port, token=args.token), \
            f"http://{host}:{port}"
    else:
        client, where = Client(args.sock), args.sock
    try:
        resp = client.call(op, **kwargs)
    except OSError as e:
        print(f"cannot reach pomegranated at {where}: {e}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(resp))
        return 0 if resp.get("ok") else 1
    if not resp.get("ok") and resp.get("accept_required"):
        print(resp.get("terms", ""), end="")
        tail = " and open the engagement." if args.cmd == "setup" else "."
        print(f"\nRe-run with --accept to affirm the terms{tail}")
        return 3
    if not resp.get("ok"):
        print(f"error: {resp.get('error')}", file=sys.stderr)
        return 1
    if args.cmd == "firewall" and getattr(args, "ruleset", False):
        print(resp.get("ruleset", ""), end="")
        return 0
    _print(args.cmd, resp)
    return 0


if __name__ == "__main__":
    sys.exit(main())
