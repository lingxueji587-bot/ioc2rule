"""Command line interface for ioc2rule."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List

from . import core

__version__ = "0.1.0"

_FORMATS = ["yara", "suricata", "sigma", "splunk", "kql"]
_EXT = {"yara": ".yar", "suricata": ".rules", "sigma": ".yml", "splunk": ".spl", "kql": ".kql"}


def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def cmd_convert(args: argparse.Namespace) -> int:
    text = _read(args.input)
    iocs = core.parse_ioc_list(text)
    fmts = [f.strip().lower() for f in args.formats.split(",") if f.strip()]
    for f in fmts:
        if f not in _FORMATS:
            print("unknown format: %s (known: %s)" % (f, ", ".join(_FORMATS)), file=sys.stderr)
            return 2
    os.makedirs(args.out, exist_ok=True)
    written: List[str] = []
    for f in fmts:
        gen = core.GENERATORS[f]
        if f == "yara":
            content = gen(iocs, name=args.name)
        elif f == "suricata":
            content = gen(iocs, sid_base=args.sid_base, name=args.name)
        elif f == "sigma":
            content = gen(iocs, name=args.name)
        else:
            content = gen(iocs, name=args.name)
        out_path = os.path.join(args.out, "ioc2rule_%s_%s%s" % (args.name, f, _EXT[f]))
        with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        written.append(os.path.basename(out_path))
    st = core.stats(iocs)
    st["generated"] = written
    st["formats"] = fmts
    with open(os.path.join(args.out, "ioc2rule_%s_stats.json" % args.name), "w", encoding="utf-8") as fh:
        json.dump(st, fh, indent=2)
    print(json.dumps(st, indent=2))
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    iocs = core.parse_ioc_list(_read(args.input))
    st = core.stats(iocs)
    print(json.dumps(st, indent=2))
    return 0 if not st["unknown"] else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="ioc2rule", description="IOC list -> detection rules")
    ap.add_argument("--version", action="version", version="ioc2rule " + __version__)
    sub = ap.add_subparsers(dest="cmd")

    c = sub.add_parser("convert", help="convert an IOC list into detection rules")
    c.add_argument("input", help="IOC list file (one per line or comma separated)")
    c.add_argument("--out", default="out", help="output directory")
    c.add_argument("--formats", default=",".join(_FORMATS), help="comma separated formats")
    c.add_argument("--name", default="ioc_list", help="rule set name")
    c.add_argument("--sid-base", type=int, default=9100000, help="first Suricata sid")
    c.set_defaults(func=cmd_convert)

    k = sub.add_parser("check", help="parse and report IOC counts")
    k.add_argument("input")
    k.set_defaults(func=cmd_check)

    args = ap.parse_args(argv)
    if not getattr(args, "func", None):
        ap.print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
