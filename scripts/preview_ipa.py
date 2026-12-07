#!/usr/bin/env python3
"""Preview an IPA and its DEB payloads using local files."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

from ipa_plan import input_checksums, input_label, inventory_report, prepare_plan, record_input


def print_preview(report):
    if "app" in report:
        app = report["app"]
        print(f"App: {app.get('CFBundleIdentifier') or 'unknown'}  "
              f"(minimum iOS {report.get('app_minimum_ios') or 'unknown'})")
    for package in report["packages"]:
        print(f"\n{package['input']}: {package.get('Package', 'unknown package')} "
              f"{package.get('Version', '')}".rstrip())
        for asset in package["assets"]:
            minimum = ", ".join(asset["minimum_ios"])
            detail = f" (minimum iOS {minimum})" if minimum else ""
            print(f"  {asset['source']} -> {asset['destination']}{detail}")
        for path in package["skipped_files"]:
            print(f"  Skipped: {path}")
    for destination, sources in report.get("possible_cyan_frameworks", {}).items():
        print(f"Cyan may add {destination} for {', '.join(sources)}")
    for warning in report.get("compatibility_warnings", []):
        print(f"Warning: {warning}")
    if "error" in report:
        print(f"Preview failed: {report['error']}", file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ipa", required=True, type=Path, help="local decrypted IPA")
    parser.add_argument("--deb", required=True, action="append", type=Path, help="local DEB, repeat in build order")
    parser.add_argument("--ipa-sha256", default="", metavar="HASH", help="expected IPA SHA-256")
    parser.add_argument("--deb-sha256", default=[], action="append", metavar="HASH",
                        help="expected DEB SHA-256, repeat in DEB order and use - to skip a slot")
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    args = parser.parse_args(argv)
    report = {"status": "failed", "inputs": [], "packages": []}
    try:
        pins = input_checksums(args.ipa_sha256, args.deb_sha256, len(args.deb))
        for index, (path, pin) in enumerate(zip([args.ipa, *args.deb], pins, strict=True)):
            record_input(path, input_label(index), pin, report)
        with tempfile.TemporaryDirectory(prefix="ipa-preview-") as folder:
            plan = prepare_plan(args.ipa, args.deb, Path(folder), report)
            report["binaries"] = inventory_report(plan.app, report)
            report["planned_load_commands"] = plan.loads
        report["status"] = "preview-complete"
    except Exception as exc:
        report["error"] = str(exc)
    report["compatibility_warnings"] = list(dict.fromkeys(report.get("compatibility_warnings", [])))
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_preview(report)
    return int("error" in report)


if __name__ == "__main__":
    sys.exit(main())
