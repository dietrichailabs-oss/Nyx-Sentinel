"""Nyx Sentinel CLI. M0.17 is monitor-only and never writes firewall rules."""
from __future__ import annotations
import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys
import time
from .country import CountryError, CountryStore, parse_country
from .feeds import FeedStore
from .policy import validate_list
from .ranges import ListError, parse_list, RangeIndex
from .monitor import collect_connections
from .enforcement import build_plan, render_nft, render_wfp
from .lab_control import load_approved_plan


def build_parser(*, enable_native_desktop=True):
    p = argparse.ArgumentParser(prog="nyx-sentinel", description="Nyx Sentinel M0.17 engineering preview — no firewall enforcement")
    commands = p.add_subparsers(dest="command", required=True)
    inspect = commands.add_parser("inspect", help="validate local list without OS changes")
    inspect.add_argument("file", type=Path)
    inspect.add_argument("--format", choices=("auto", "cidr", "p2p", "p2b", "dat"), default="auto")
    lookup = commands.add_parser("lookup", help="lookup list indicators (never a firewall verdict)")
    lookup.add_argument("file", type=Path)
    lookup.add_argument("ip")
    lookup.add_argument("--format", choices=("auto", "cidr", "p2p", "p2b", "dat"), default="auto")
    load = commands.add_parser("import", help="atomically store validated manual list")
    load.add_argument("source_id")
    load.add_argument("file", type=Path)
    load.add_argument("--format", choices=("auto", "cidr", "p2p", "p2b", "dat"), default="auto")
    load.add_argument("--provider", default="manual import")
    load.add_argument("--license", default="unverified")
    load.add_argument("--storage", type=Path)
    monitor = commands.add_parser("monitor", help="passively observe OS sockets; no attack or block verdicts")
    monitor.add_argument("--interval", type=float, default=2.0)
    monitor.add_argument("--once", action="store_true")
    gui = commands.add_parser("gui", help="open the unified desktop dashboard")
    client = commands.add_parser("review-client", help="authenticated Linux offline review inspection; no activation")
    for command in (gui, client):
        required = command is client
        command.add_argument("--review-directory", required=required)
        command.add_argument("--service-uid", type=int, required=required)
        command.add_argument("--client-gid", type=int, required=required)
        command.add_argument("--approve-digest", required=required)
    client.add_argument("--exercise-review", action="store_true", help="explicit one-shot inactive review followed by cancel")

    client.add_argument("--endpoint-plan", type=Path, help="Linux only: explicit local plan for observed coverage before review/cancel; requires --exercise-review")

    if enable_native_desktop and sys.platform == "linux":
        desktop = commands.add_parser("lab-desktop", help="explicit isolated Linux native enforcement desktop")
        desktop.add_argument("--isolated-lab", action="store_true", required=True)
        desktop.add_argument("--review-directory", required=True)
        desktop.add_argument("--client-gid", type=int, required=True)
        desktop.add_argument("--approve-digest", required=True)
        desktop.add_argument("--plan", type=Path, required=True)

    if enable_native_desktop and sys.platform == "win32":
        win_lab = commands.add_parser("windows-country-desktop", help="explicit Windows test-app blocking dashboard")
        win_lab.add_argument("--isolated-hyperv-lab", action="store_true", required=True)
        win_lab.add_argument("--plan", type=Path, required=True)
        win_lab.add_argument("--approve-digest", required=True)

    country_inspect = commands.add_parser("country-inspect", help="inspect locally cached or offline country file")
    country_inspect.add_argument("code", help="two-letter ISO country code")
    country_inspect.add_argument("--file", type=Path, help="offline ipverse JSON fixture")
    country_inspect.add_argument("--storage", type=Path)
    country_update = commands.add_parser("country-refresh", help="explicitly download and validate a country file")
    country_update.add_argument("code")
    country_update.add_argument("--storage", type=Path)
    country_stage = commands.add_parser("country-stage", help="record an INACTIVE country blocking selection")
    country_stage.add_argument("code")
    country_stage.add_argument("--storage", type=Path)
    country_unstage = commands.add_parser("country-unstage", help="remove an inactive country selection")
    country_unstage.add_argument("code")
    country_unstage.add_argument("--storage", type=Path)
    country_match = commands.add_parser("country-match", help="lookup staged country indicators; NOT actual blocking")
    country_match.add_argument("ip")
    country_match.add_argument("--storage", type=Path)
    country_list = commands.add_parser("country-staged", help="list staged countries (all INACTIVE)")
    country_list.add_argument("--storage", type=Path)
    preview = commands.add_parser("policy-preview", help="compile staged country/local lists to an INACTIVE lab policy")
    preview.add_argument("--country", action="append", default=[], help="cached country code (repeatable)")
    preview.add_argument("--country-storage", type=Path)
    preview.add_argument("--list", action="append", type=Path, default=[])
    preview.add_argument("--essential", action="append", required=True, help="reviewed essential address/network (repeatable)")
    preview.add_argument("--except-ip", action="append", default=[], help="Sentinel exception (repeatable)")
    preview.add_argument("--direction", choices=("in", "out", "both"), default="both")
    preview.add_argument("--lease", type=int, default=60)
    preview.add_argument("--render", choices=("json", "nft", "wfp"), default="json")
    check = commands.add_parser("lab-plan-check", help="validate exact approved plan and backend limits; never activates rules")
    check.add_argument("file", type=Path)
    check.add_argument("--approve-digest", required=True)
    check.add_argument("--backend", choices=("wfp", "nft"), required=True)
    return p


def run(argv=None, *, enable_native_desktop=True) -> int:
    args = build_parser(enable_native_desktop=enable_native_desktop).parse_args(argv)
    try:
        if args.command in ("inspect", "lookup"):
            parsed = parse_list(args.file.read_bytes(), args.format)
            verdict = validate_list(parsed)
            if args.command == "inspect":
                print(json.dumps({"status": "validated; NOT enforced", **asdict(verdict)}, indent=2))
            else:
                matches = RangeIndex(parsed).lookup(args.ip)
                for match in matches:
                    print(f"{match.action.upper()} list match ({match.label or 'no label'}); NOT a firewall verdict")
                if not matches:
                    print("No list match; this does not prove the address is safe.")
        elif args.command == "import":
            feed, verdict = FeedStore(args.storage).put(args.source_id, args.file.read_bytes(), fmt=args.format,
                                                       provider=args.provider, license=args.license)
            print(f"Stored {feed.source_id}: {verdict.records} records, SHA-256 {feed.sha256}; NOT enforced")
        elif args.command == "monitor":
            if args.interval < 0.2:
                raise ListError("monitor interval must be >=0.2s")
            while True:
                observations = collect_connections()
                for obs in observations:
                    print(json.dumps(asdict(obs), sort_keys=True))
                print(f"OBSERVATIONS {len(observations)}; not verified attacks or blocks", file=sys.stderr)
                if args.once:
                    break
                time.sleep(args.interval)
        elif args.command == "policy-preview":
            from ipaddress import ip_network
            from .ranges import RangeRecord
            from itertools import chain
            def records():
                for path in args.list:
                    if path.stat().st_size > 64 * 1024 * 1024:
                        raise ListError("local list exceeds size limit")
                    yield from parse_list(path.read_bytes())
                store = CountryStore(args.country_storage)
                for code in args.country:
                    feed = store.get(code)
                    for text in chain(feed.ipv4, feed.ipv6):
                        net = ip_network(text, strict=True)
                        yield RangeRecord(int(net.network_address), int(net.broadcast_address), net.version, feed.code)
            plan = build_plan(records(), essential=args.essential, exceptions=args.except_ip,
                              directions=("in", "out") if args.direction == "both" else (args.direction,),
                              lease_seconds=args.lease)
            print(f"INACTIVE LAB PREVIEW sha256={plan.digest} prefixes={plan.prefix_count}", file=sys.stderr)
            if args.render == "nft":
                print(render_nft(plan, "nyx_sentinel_0000000000000000"), end="")
            elif args.render == "wfp":
                print(render_wfp(plan), end="")
            else:
                print(json.dumps(asdict(plan), indent=2))
        elif args.command == "lab-plan-check":
            plan = load_approved_plan(args.file, args.approve_digest)
            if args.backend == "wfp":
                render_wfp(plan)
            else:
                render_nft(plan, "nyx_sentinel_0000000000000000")
            print(json.dumps({"status": "VALIDATED INACTIVE PLAN", "backend": args.backend,
                              "sha256": plan.digest, "prefixes": plan.prefix_count,
                              "lease_seconds": plan.lease_seconds, "traffic_verified": False}, indent=2))
        elif args.command == "windows-country-desktop":
            from .gui import launch
            from .windows_country_desktop import WindowsCountryApproval
            launch(windows_lab=WindowsCountryApproval.load(args.plan, args.approve_digest))
        elif args.command == "lab-desktop":
            from .gui import launch
            from .native_desktop import NativeDesktopApproval
            approval = NativeDesktopApproval.load(directory=args.review_directory,
                                                  client_gid=args.client_gid,
                                                  digest=args.approve_digest, plan_path=args.plan)
            launch(native_lab=approval)
        elif args.command in ("gui", "review-client"):
            from .review_client import ReviewEndpoint, run_review_client
            values = (args.review_directory, args.service_uid, args.client_gid, args.approve_digest)
            if any(value is not None for value in values) and not all(value is not None for value in values):
                raise ValueError("all four explicit review endpoint settings required")
            endpoint = ReviewEndpoint(*values) if all(value is not None for value in values) else None
            if args.command == "gui":
                from .gui import launch
                launch(review_endpoint=endpoint)
            else:
                extra = {}
                if args.endpoint_plan is not None:
                    if not args.exercise_review:
                        raise ValueError("--endpoint-plan requires --exercise-review")
                    from .review_client import run_endpoint_review_client
                    plan = load_approved_plan(args.endpoint_plan, endpoint.digest)
                    reviewed, coverage = run_endpoint_review_client(endpoint, plan)
                    result = asdict(reviewed)
                    extra = {"client_endpoint_review": {**asdict(coverage),
                             "scope": "CALLING_CLIENT_NETWORK_NAMESPACE_ONLY",
                             "service_attestation": False, "dns_vpn_completeness": False}}
                else:
                    result = asdict(run_review_client(endpoint, exercise_review=args.exercise_review))
                result.pop("challenge")
                print(json.dumps({**result, **extra, "mode": "OFFLINE_REVIEW_ONLY", "firewall_active": False,
                                  "traffic_verified": False}, indent=2))
        elif args.command.startswith("country-"):
            store = CountryStore(args.storage)
            if args.command == "country-inspect":
                feed = parse_country(args.file.read_bytes(), args.code) if args.file else store.get(args.code)
                print(json.dumps({"code": feed.code, "name": feed.name,
                                  "ipv4_prefixes": len(feed.ipv4), "ipv6_prefixes": len(feed.ipv6),
                                  "protected_records_removed": feed.discarded,
                                  "retrieved_utc": feed.retrieved_utc, "sha256": feed.digest,
                                  "source": feed.source, "enforcement": "INACTIVE"}, indent=2))
            elif args.command == "country-refresh":
                feed = store.refresh(args.code)
                print(f"Downloaded + validated {feed.name}: {feed.count:,} prefixes; last-good stored; NOT enforced")
            elif args.command == "country-stage":
                target = args.code.upper()
                selected = store.set_staged((*store.staged(), target))
                print(f"Staged {target}: {', '.join(selected)} — INACTIVE, no firewall change")
            elif args.command == "country-unstage":
                selected = store.set_staged(tuple(c for c in store.staged() if c != args.code.upper()))
                print(f"Staged: {', '.join(selected) or '(none)'} — no firewall change")
            elif args.command == "country-staged":
                print(json.dumps({"countries": store.staged(), "enforcement": "INACTIVE"}, indent=2))
            elif args.command == "country-match":
                hits = []
                for code in store.staged():
                    feed = store.get(code)
                    if feed.index().lookup(args.ip):
                        hits.append({"code": code, "name": feed.name, "source": feed.source})
                print(json.dumps({"ip": args.ip, "country_indicators": hits,
                                  "firewall_verdict": "NOT OBSERVED / NOT ENFORCED"}, indent=2))
        return 0
    except (ListError, CountryError, OSError, RuntimeError, ValueError) as exc:
        print(f"Sentinel STOP: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(run())
