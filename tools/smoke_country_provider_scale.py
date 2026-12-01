"""Measure real provider-list handling and existing backend plan ceilings.

Read-only engineering probe: fetch public country data, stage in a temporary
directory, compile and revalidate the exact shared policy, and render text.
No sudo, subprocess, firewall operation, service activation, or raw-feed export.
A capacity refusal is a failed qualification, not evidence of enforcement.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import platform
from tempfile import TemporaryDirectory
import time

from nyx_sentinel.country import CountryStore, check_code, download_country
from nyx_sentinel.enforcement import MAX_WINDOWS_FILTERS, render_nft, render_wfp
from nyx_sentinel.lab_control import decode_plan, encode_plan
from nyx_sentinel.ranges import ListError

# Explicit synthetic documentation endpoints, never production network inventory.
ESSENTIAL = ("192.0.2.1/32", "2001:db8::1/128")
TABLE = "nyx_sentinel_0123456789abcdef"


def assess(code: str) -> dict:
    result = {"country": code, "status": "NOT_QUALIFIED",
              "scope": "public provider data and offline plan rendering only"}
    started = time.monotonic()
    stage = "download"
    try:
        raw = download_country(code, timeout=30.0)
        result["source_bytes"] = len(raw)
        result["source_sha256"] = sha256(raw).hexdigest()
        stage = "admit_and_stage"
        with TemporaryDirectory(prefix="sentinel-country-scale-") as directory:
            store = CountryStore(directory)
            feed = store.put(code, raw)
            result.update(source=feed.source, retrieved_utc=feed.retrieved_utc,
                          cached_ipv4=len(feed.ipv4), cached_ipv6=len(feed.ipv6),
                          discarded_records=feed.discarded)
            store.set_staged([code])
            stage = "compile_and_roundtrip"
            compiled = store.compile_staged(
                essential=ESSENTIAL, directions=("in", "out"), lease_seconds=60)
            plan = compiled.plan
            if compiled.sources != ((code, result["source_sha256"]),):
                raise ValueError("compiled policy provenance mismatch")
            encoded = encode_plan(plan)
            if decode_plan(encoded) != plan:
                raise ValueError("compiled policy roundtrip mismatch")
            result.update(plan_sha256=plan.digest, plan_bytes=len(encoded),
                          effective_ipv4=len(plan.ipv4), effective_ipv6=len(plan.ipv6),
                          required_wfp_filters=plan.prefix_count * len(plan.directions),
                          current_wfp_filter_ceiling=MAX_WINDOWS_FILTERS)
            stage = "linux_text_render"
            nft = render_nft(plan, TABLE)
            result["linux_plan_render"] = "PASS_READ_ONLY"
            result["nft_batch_bytes"] = len(nft.encode("ascii"))
            stage = "windows_text_render"
            try:
                payload = render_wfp(plan)
            except ListError as exc:
                result["windows_plan_render"] = "NOT_QUALIFIED"
                result["windows_reason"] = str(exc)
            else:
                result["windows_plan_render"] = "PASS_READ_ONLY"
                result["wfp_payload_bytes"] = len(payload.encode("ascii"))
                result["status"] = "PASS_READ_ONLY"
    except Exception as exc:
        # Preserve provider/parser/size failures; do not convert them to passes.
        result.update(failed_stage=stage, error_type=type(exc).__name__,
                      error=str(exc)[:500])
    result["elapsed_seconds"] = round(time.monotonic() - started, 3)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--countries", nargs="+", default=["CN", "RU", "US"])
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    codes = [check_code(c) for c in args.countries]
    if not 1 <= len(codes) <= 4 or len(set(codes)) != len(codes):
        parser.error("select one to four distinct countries")
    rows = []
    for code in codes:
        row = assess(code)
        rows.append(row)
        print(json.dumps(row, sort_keys=True), flush=True)
    passed = all(row["status"] == "PASS_READ_ONLY" for row in rows)
    report = {
        "status": "PASS_READ_ONLY" if passed else "NOT_QUALIFIED",
        "python": platform.python_version(),
        "scope": "real provider admission and text rendering; no native capacity, packet or production proof",
        "countries": rows,
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                           encoding="utf-8")
    return 0 if passed else 2


if __name__ == "__main__":
    raise SystemExit(main())
