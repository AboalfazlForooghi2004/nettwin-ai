"""NetTwin AI command-line entry point."""
from __future__ import annotations

import argparse
import json
import os
import platform
import sys
from pathlib import Path

from nettwin import __version__
from nettwin.ai_explain import explain
from nettwin.linux_diagnosis import diagnose_linux
from nettwin.linux_routing import route_lookup
from nettwin.linux_snapshot import collect_snapshot
from nettwin.nat_inventory import inventory_nat
from nettwin.nft_filter import CT_STATES, evaluate_filter
from nettwin.offline_routing import offline_route
from nettwin.snapshot_diff import compare_snapshots


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="nettwin")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command")
    snapshot = commands.add_parser("snapshot", help="Collect read-only Linux network state")
    snapshot.add_argument("-o", "--output", type=Path, required=True)
    diff = commands.add_parser("diff", help="Compare two Linux snapshots")
    diff.add_argument("before", type=Path)
    diff.add_argument("after", type=Path)
    diff.add_argument("--configuration", action="store_true", help="Ignore supported runtime counters")
    diff.add_argument("--fail-on-change", action="store_true", help="Exit 3 on complete changed comparison")
    route = commands.add_parser("route", help="Query the live Linux kernel routing decision")
    route.add_argument("--dst", required=True)
    route.add_argument("--src")
    route.add_argument("--mark", type=lambda value: int(value, 0))
    offline = commands.add_parser("route-offline", help="Model scoped IPv4 routing from a snapshot")
    offline.add_argument("snapshot", type=Path)
    offline.add_argument("--dst", required=True)
    offline.add_argument("--src", required=True)
    offline.add_argument("--mark", type=lambda value: int(value, 0), default=0)
    firewall = commands.add_parser("filter-offline", help="Model one nftables filter hook")
    firewall.add_argument("snapshot", type=Path)
    firewall.add_argument("--src", required=True)
    firewall.add_argument("--dst", required=True)
    firewall.add_argument("--protocol", choices=["tcp", "udp"], default="tcp")
    firewall.add_argument("--dport", type=int, required=True)
    firewall.add_argument("--sport", type=int)
    firewall.add_argument("--iifname")
    firewall.add_argument("--oifname")
    firewall.add_argument("--ct-state", choices=sorted(CT_STATES))
    nat = commands.add_parser("nat-inventory", help="List configured nftables NAT statements")
    nat.add_argument("snapshot", type=Path)
    firewall.add_argument("--hook", choices=["input", "output", "forward"], default="input")
    diagnosis = commands.add_parser("diagnose", help="Combine scoped offline routing and filter findings")
    diagnosis.add_argument("snapshot", type=Path)
    diagnosis.add_argument("--src", required=True)
    diagnosis.add_argument("--dst", required=True)
    diagnosis.add_argument("--protocol", choices=["tcp", "udp"], default="tcp")
    diagnosis.add_argument("--dport", type=int, required=True)
    diagnosis.add_argument("--sport", type=int)
    diagnosis.add_argument("--mark", type=lambda value: int(value, 0), default=0)
    diagnosis.add_argument("--hook", choices=["input", "output", "forward"], default="forward")
    diagnosis.add_argument("--iifname")
    diagnosis.add_argument("--oifname")
    diagnosis.add_argument("--ct-state", choices=sorted(CT_STATES))
    diagnosis.add_argument("--reverse-mark", type=lambda value: int(value, 0), help="Model swapped addresses with explicit return mark")
    diagnosis.add_argument("--explain", action="store_true", help="Send allowlisted diagnostic codes to Cloudflare AI")
    diagnosis.add_argument("--language", choices=["en", "fa"], default="en")
    diagnosis.add_argument("--expected-return-oif", help="Compare return lookup to an explicitly expected interface")
    candidate = commands.add_parser("candidate-diagnose", help="Analyze a local multi-vendor evidence bundle")
    candidate.add_argument("bundle", type=Path)
    scenario = commands.add_parser("candidate-what-if", help="Compare one hypothetical route, link or next-hop change")
    scenario.add_argument("bundle", type=Path)
    cisco = commands.add_parser("collect-cisco", help="Experimental authorized-lab Cisco evidence export")
    cisco.add_argument("--host", required=True)
    cisco.add_argument("--port", type=int, default=22)
    cisco.add_argument("--device-id", required=True)
    cisco.add_argument("--scope-id", required=True)
    cisco.add_argument("--authorized-lab", action="store_true", required=True)
    cisco.add_argument("-o", "--output", type=Path, required=True)
    fortios = commands.add_parser("collect-fortios", help="Experimental authorized-lab direct SSH exec")
    fortios.add_argument("--host", required=True)
    fortios.add_argument("--port", type=int, default=22)
    fortios.add_argument("--device-id", required=True)
    fortios.add_argument("--scope-id", required=True)
    fortios.add_argument("--authorized-lab", action="store_true", required=True)
    fortios.add_argument("-o", "--output", type=Path, required=True)
    linux_import = commands.add_parser("evidence-linux", help="Convert a local Linux snapshot")
    linux_import.add_argument("snapshot", type=Path)
    linux_import.add_argument("--device-id", required=True)
    linux_import.add_argument("--scope-id", required=True)
    linux_import.add_argument("-o", "--output", type=Path, required=True)
    assemble = commands.add_parser("bundle-build", help="Combine local evidence with explicit analysis settings")
    assemble.add_argument("manifest", type=Path)
    assemble.add_argument("evidence", type=Path, nargs="+")
    assemble.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command is None:
        print(f"NetTwin AI v{__version__} — startup OK")
        return 0
    if args.command in {"evidence-linux", "bundle-build"}:
        from nettwin.collect.lab_bundle import (
            assemble_bundle,
            import_linux_snapshot,
            write_local_model,
        )

        try:
            if args.command == "evidence-linux":
                model = import_linux_snapshot(
                    args.snapshot, device_id=args.device_id, scope_id=args.scope_id,
                )
            else:
                model = assemble_bundle(args.manifest, args.evidence)
            write_local_model(args.output, model)
        except (OSError, ValueError):
            print("Local evidence import or bundle assembly failed.", file=sys.stderr)
            return 1
        print("Private local output saved.")
        return 0
    if args.command == "collect-cisco":
        from nettwin.collect.cisco_export import collect_cisco_evidence, required_evidence_observed
        from nettwin.collect.lab_bundle import write_local_model

        try:
            if args.output.exists() or args.output.is_symlink():
                raise ValueError("Output already exists.")
            evidence = collect_cisco_evidence(
                host=args.host, port=args.port, device_id=args.device_id, scope_id=args.scope_id,
                username=os.environ.get("NETTWIN_DEVICE_USERNAME", ""),
                password=os.environ.get("NETTWIN_DEVICE_PASSWORD", ""),
            )
            write_local_model(args.output, evidence)
        except (OSError, ValueError):
            print("Cisco collection or output failed; check authorized lab access.", file=sys.stderr)
            return 1
        print("Private local Cisco evidence saved.")
        return 0 if required_evidence_observed(evidence) else 2
    if args.command == "collect-fortios":
        from nettwin.collect.evidence import EvidenceStatus
        from nettwin.collect.fortios_direct import collect_fortios_direct
        from nettwin.collect.lab_bundle import write_local_model
        from nettwin.collect.vendor import FORTIGATE_OPTIONAL_COMMANDS

        try:
            if args.output.exists() or args.output.is_symlink():
                raise ValueError("Output already exists.")
            evidence = collect_fortios_direct(
                host=args.host, port=args.port, device_id=args.device_id, scope_id=args.scope_id,
                username=os.environ.get("NETTWIN_DEVICE_USERNAME", ""),
                password=os.environ.get("NETTWIN_DEVICE_PASSWORD", ""),
            )
            write_local_model(args.output, evidence)
        except (OSError, ValueError):
            print("FortiOS collection or output failed; check authorized lab access.", file=sys.stderr)
            return 1
        print("Local FortiOS evidence saved.")
        return 2 if any(
            section.status != EvidenceStatus.OBSERVED
            for name, section in evidence.sections.items()
            if name not in FORTIGATE_OPTIONAL_COMMANDS
        ) else 0
    if args.command in {"candidate-diagnose", "candidate-what-if"}:
        from nettwin.collect.lab_bundle import analyze_bundle, load_bundle

        try:
            bundle = load_bundle(args.bundle)
            report = analyze_bundle(bundle, what_if=args.command == "candidate-what-if")
        except (OSError, ValueError):
            print("Invalid or unsupported local evidence bundle.", file=sys.stderr)
            return 1
        print(report.model_dump_json(indent=2))
        return 0
    if args.command == "diff":
        try:
            before = json.loads(args.before.read_text(encoding="utf-8"))
            after = json.loads(args.after.read_text(encoding="utf-8"))
            report = compare_snapshots(before, after, configuration=args.configuration)
        except (OSError, ValueError) as exc:
            print(f"Could not compare snapshots: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(report, indent=2))
        if not report["complete"]:
            return 2
        return 3 if args.fail_on_change and report["changed"] else 0
    if args.command == "route-offline":
        try:
            data = json.loads(args.snapshot.read_text(encoding="utf-8"))
            report = offline_route(data, args.dst, source=args.src, mark=args.mark)
        except (OSError, ValueError) as exc:
            print(f"Invalid offline query: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(report, indent=2))
        return 2 if report["status"] == "unknown" else 0
    if args.command == "nat-inventory":
        try:
            data = json.loads(args.snapshot.read_text(encoding="utf-8"))
            report = inventory_nat(data)
        except (OSError, ValueError):
            print("Invalid snapshot", file=sys.stderr)
            return 1
        print(json.dumps(report, indent=2))
        return 2 if report["status"] == "unknown" else 0
    if args.command == "filter-offline":
        try:
            data = json.loads(args.snapshot.read_text(encoding="utf-8"))
            report = evaluate_filter(
                data, source=args.src, destination=args.dst, protocol=args.protocol,
                dport=args.dport, sport=args.sport, hook=args.hook,
                iifname=args.iifname, oifname=args.oifname, ct_state=args.ct_state,
            )
        except (OSError, ValueError) as exc:
            print(f"Invalid filter query: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(report, indent=2))
        return 2 if report["status"] == "unknown" else 0
    if args.command == "diagnose":
        try:
            data = json.loads(args.snapshot.read_text(encoding="utf-8"))
            report = diagnose_linux(
                data, source=args.src, destination=args.dst, protocol=args.protocol,
                dport=args.dport, sport=args.sport, mark=args.mark, hook=args.hook,
                iifname=args.iifname, oifname=args.oifname, ct_state=args.ct_state,
                reverse_mark=args.reverse_mark, expected_return_oif=args.expected_return_oif,
            )
        except (OSError, ValueError) as exc:
            print(f"Invalid diagnosis query: {exc}", file=sys.stderr)
            return 1
        if args.explain:
            report["ai_explanation"] = explain(report, language=args.language)
        print(json.dumps(report, indent=2))
        return 2 if report["status"] == "incomplete" else 0
    if platform.system() != "Linux":
        print("Linux snapshots require Linux.", file=sys.stderr)
        return 1
    if args.command == "route":
        try:
            report = route_lookup(args.dst, source=args.src, mark=args.mark)
        except ValueError as exc:
            print(f"Invalid route query: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(report, indent=2))
        return 0 if report["status"] == "observed" else 2
    data = collect_snapshot()
    try:
        # Never overwrite existing files; restrict new files to the invoking user.
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
            handle.write("\n")
    except OSError as exc:
        print(f"Could not write snapshot: {exc}", file=sys.stderr)
        return 1
    if not data["complete"]:
        print("Snapshot saved with incomplete evidence; inspect section statuses.", file=sys.stderr)
        return 2
    print("Snapshot saved.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
