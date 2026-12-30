"""Command-line interface for the binary triage tool."""

import argparse
import json
import os
import sys

from .format_detect import detect_format
from .pe import analyze_pe
from .elf import analyze_elf
from .report import format_report, format_json


def analyze(path: str):
    fmt = detect_format(path)
    if fmt == "PE":
        try:
            return analyze_pe(path)
        except Exception as e:
            raise RuntimeError("Failed to parse PE: %s" % e)
    if fmt == "ELF":
        try:
            return analyze_elf(path)
        except Exception as e:
            raise RuntimeError("Failed to parse ELF: %s" % e)
    # unknown: still extract strings
    import hashlib
    with open(path, "rb") as f:
        data = f.read()
    from .strings import analyze_strings
    return {
        "path": path,
        "format": "UNKNOWN",
        "size": os.path.getsize(path),
        "sha256": hashlib.sha256(data).hexdigest(),
        "strings": analyze_strings(data),
        "packing_indicators": [],
        "sections": [],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(prog="triage", description="Static triage of a binary file.")
    parser.add_argument("file", help="Path to the binary to triage.")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of a text report.")
    parser.add_argument("--min-string", type=int, default=4, help="Minimum string length (default 4).")
    args = parser.parse_args(argv)

    path = args.file
    if not os.path.isfile(path):
        print("Error: file not found: %s" % path, file=sys.stderr)
        return 2

    try:
        report = analyze(path)
    except RuntimeError as e:
        print("Error: %s" % e, file=sys.stderr)
        return 1
    # re-run strings with min length if requested
    if args.min_string != 4:
        from .strings import analyze_strings
        with open(path, "rb") as f:
            data = f.read()
        report["strings"] = analyze_strings(data, min_len=args.min_string)

    if args.json:
        print(format_json(report))
    else:
        print(format_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
