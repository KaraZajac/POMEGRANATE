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
    elif cmd == "log":
        for row in resp["log"]:
            extra = {k: v for k, v in row.items()
                     if k not in ("ts", "mono", "pos", "event")}
            tail = ("  " + json.dumps(extra)) if extra else ""
            print(f"{row.get('ts', '')}  {row.get('event', '?')}{tail}")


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
    if c == "token":
        return "token", {}
    if c == "firewall":
        return "firewall", {}
    if c == "uplink":
        return "uplink", {}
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
