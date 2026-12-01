# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""pomctl — the command-line client for pomegranated.

A thin client of the core API (see api.py): it sends one request and prints the
reply, as a small table for people or as one line of JSON with ``--json`` for
scripts. ``python -m pomegranate.cli ...``, or the ``pomctl`` shim in bin/.
"""
import argparse
import json
import sys

from .api import Client, sock_path


def _print_interfaces(ifaces):
    width = max((len(i["name"]) for i in ifaces), default=5)
    print(f"{'IFACE':<{width}}  {'KIND':<8}  {'ROLE':<10}  STATE  ADDRESSES")
    for i in ifaces:
        print(f"{i['name']:<{width}}  {i['kind']:<8}  {i['role']:<10}  "
              f"{'up' if i['up'] else 'down':<5}  "
              f"{', '.join(i['addrs']) or '-'}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pomctl",
                                 description="talk to pomegranated")
    ap.add_argument("--sock", default=sock_path(), help="API socket path")
    ap.add_argument("--json", action="store_true",
                    help="print the raw reply as one line of JSON")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="is the service up, and what version")
    sub.add_parser("interfaces", aliases=["if"],
                   help="the interfaces and their roles")
    sr = sub.add_parser("set-role", help="assign a role to an interface")
    sr.add_argument("iface")
    sr.add_argument("role")
    args = ap.parse_args(argv)

    client = Client(args.sock)
    try:
        if args.cmd == "set-role":
            resp = client.call("set-role", iface=args.iface, role=args.role)
        elif args.cmd in ("interfaces", "if"):
            resp = client.call("interfaces")
        else:
            resp = client.call("status")
    except OSError as e:
        print(f"cannot reach pomegranated at {args.sock}: {e}",
              file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(resp))
        return 0 if resp.get("ok") else 1
    if not resp.get("ok"):
        print(f"error: {resp.get('error')}", file=sys.stderr)
        return 1
    if args.cmd == "status":
        print(f"pomegranated {resp['version']}  pid {resp['pid']}  "
              f"up {resp['uptime']:.0f}s  {resp['sock']}")
    elif args.cmd in ("interfaces", "if"):
        _print_interfaces(resp["interfaces"])
    elif args.cmd == "set-role":
        applied = resp.get("applied") or {}
        note = f"  (link {applied['action']})" if applied.get("ok") else ""
        print(f"{resp['iface']} -> {resp['role']}{note}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
