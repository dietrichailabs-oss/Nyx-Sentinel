"""Fetch authoritative RIR snapshots and compare broad CN/RU/US provider CIDRs.

HTTPS provenance and exact digests, not signature authentication. No raw
registry records or opaque organization IDs are exported. No activation.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
from urllib.request import build_opener, HTTPRedirectHandler, Request

from nyx_sentinel.country import CountryError, download_country, parse_country
from nyx_sentinel.registry_coverage import (
    MAX_REGISTRY_BYTES, MAX_REGISTRY_ROWS, parse_snapshot, broad_prefix_evidence,
)

SOURCES = {
    "afrinic": "https://ftp.afrinic.net/stats/afrinic/delegated-afrinic-extended-latest",
    "apnic": "https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest",
    "arin": "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
    "lacnic": "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
    "ripencc": "https://ftp.ripe.net/ripe/stats/delegated-ripencc-extended-latest",
}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("registry redirect refused")


def fetch(url):
    with build_opener(NoRedirect()).open(Request(url, headers={
        "User-Agent": "NyxSentinelRegistryEvidence/1",
        "Accept-Encoding": "identity"}), timeout=30) as response:
        if response.status != 200:
            raise ValueError("registry HTTP status")
        return response.read(MAX_REGISTRY_BYTES + 1)



def count_receipt(raw: bytes) -> dict:
    """Bounded aggregate diagnostics only; never used to validate a snapshot."""
    if not 0 < len(raw) <= MAX_REGISTRY_BYTES:
        return {"status": "UNAVAILABLE_BYTE_BUDGET"}
    lines = (line.strip() for line in raw.decode("ascii").splitlines())
    records = (line.split("|") for line in lines if line and not line.startswith("#"))
    header = next(records, [])
    if len(header) != 7:
        return {"status": "UNAVAILABLE_HEADER"}
    counts, summaries, statuses = Counter(), {}, Counter()
    for cols in records:
        if len(cols) == 6 and cols[-1] == "summary" and cols[2] in ("ipv4", "ipv6", "asn"):
            summaries[cols[2]] = int(cols[4])
            continue
        kind = cols[2] if len(cols) >= 7 and cols[2] in ("ipv4", "ipv6", "asn") else "other"
        counts[kind] += 1
        status = cols[6] if len(cols) >= 7 and cols[6] in ("available", "reserved", "allocated", "assigned") else "other"
        statuses[status] += 1
        if sum(counts.values()) > MAX_REGISTRY_ROWS:
            return {"status": "UNAVAILABLE_ROW_BUDGET"}
    return {"status": "DIAGNOSTIC_ONLY", "header_records": int(header[3]),
            "observed_records": sum(counts.values()), "observed_by_kind": dict(counts),
            "summary_by_kind": summaries, "observed_by_status": dict(statuses)}


def dated_afrinic_diagnostic(primary: dict, today) -> tuple[dict, object]:
    """Try one official prior-day file, never replace a failed latest source."""
    previous = today - timedelta(days=1)
    url = ("https://ftp.afrinic.net/stats/afrinic/"
           f"{previous.year}/delegated-afrinic-extended-{previous:%Y%m%d}")
    entry = {"url": url, "scope": "prior-day diagnostic only; not current qualification"}
    try:
        raw = fetch(url)
        entry.update(sha256=sha256(raw).hexdigest(), bytes=len(raw))
        entry["same_bytes_as_latest"] = entry["sha256"] == primary.get("sha256")
        snapshot = parse_snapshot(raw, "afrinic", today=today)
        entry.update(end_date=str(snapshot.end_date), address_records=len(snapshot.records))
        return entry, snapshot
    except Exception as exc:
        entry.update(error_type=type(exc).__name__, error=str(exc)[:240])
        if "raw" in locals():
            try:
                entry["count_receipt"] = count_receipt(raw)
            except (ValueError, UnicodeError):
                entry["count_receipt"] = {"status": "UNAVAILABLE_MALFORMED"}
        return entry, None


def assess_country(raw: bytes, code: str, snapshots: tuple) -> dict:
    """Bind corroboration and unchanged strict admission to the same bytes.

    Independent results: a registration match cannot admit a rejected feed.
    No staging, subset creation, or change to a country admission ceiling.
    """
    digest = sha256(raw).hexdigest()
    try:
        evidence = broad_prefix_evidence(raw, code, snapshots, report_unavailable=True)
    except Exception as exc:
        evidence = {"country": code, "status": "NOT_CORROBORATED",
                    "error_type": type(exc).__name__, "error": str(exc)[:240]}
    if evidence.get("source_sha256", digest) != digest:
        raise ValueError("registry evidence source digest mismatch")
    evidence["source_sha256"] = digest
    evidence["source_bytes"] = len(raw)
    try:
        feed = parse_country(raw, code)
    except CountryError as exc:
        admission = {"status": "REFUSED", "reason": str(exc)[:240]}
    else:
        if feed.digest != digest:
            raise ValueError("strict admission source digest mismatch")
        admission = {"status": "PASS_STRICT_PARSE_ONLY",
                     "ipv4": len(feed.ipv4), "ipv6": len(feed.ipv6),
                     "discarded_records": feed.discarded}
    evidence["strict_country_admission"] = admission
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    report = {"status": "NOT_QUALIFIED", "registries": {}, "countries": [],
              "scope": "read-only corroboration, no admission or native proof"}
    snapshots = []
    diagnostic_snapshot = None
    today = datetime.now(timezone.utc).date()
    for registry, url in SOURCES.items():
        entry = {"url": url}
        report["registries"][registry] = entry
        raw = None
        try:
            raw = fetch(url)
            entry.update(sha256=sha256(raw).hexdigest(), bytes=len(raw))
            snapshot = parse_snapshot(raw, registry)
            snapshots.append(snapshot)
            entry.update(end_date=str(snapshot.end_date),
                         address_records=len(snapshot.records),
                         unknown_admitted_address_records=sum(
                             not r.country and r.status in ("allocated", "assigned")
                             for r in snapshot.records))
        except Exception as exc:
            entry.update(error_type=type(exc).__name__, error=str(exc)[:240])
            if registry == "afrinic" and isinstance(exc, ValueError) and "registry record count" in str(exc):
                if raw is not None:
                    try:
                        entry["count_receipt"] = count_receipt(raw)
                    except (ValueError, UnicodeError):
                        entry["count_receipt"] = {"status": "UNAVAILABLE_MALFORMED"}
                diagnostic, diagnostic_snapshot = dated_afrinic_diagnostic(entry, today)
                report["afrinic_prior_day_diagnostic"] = diagnostic
    for code in ("CN", "RU", "US"):
        try:
            raw = download_country(code, timeout=30)
            evidence = assess_country(raw, code, tuple(snapshots))
            if diagnostic_snapshot is not None and len(snapshots) == 4:
                # The primary status remains NOT_CORROBORATED regardless of
                # the mixed-date diagnostic. Use identical provider bytes.
                evidence["prior_day_afrinic_comparison"] = assess_country(
                    raw, code, tuple(snapshots) + (diagnostic_snapshot,))
            report["countries"].append(evidence)
        except Exception as exc:
            report["countries"].append({"country": code, "status": "NOT_CORROBORATED",
                                        "error_type": type(exc).__name__, "error": str(exc)[:240]})
    if all(c["status"] in ("CORROBORATED_BROAD_ONLY", "NO_BROAD_PREFIXES")
           for c in report["countries"]):
        report["status"] = "BROAD_EVIDENCE_ONLY"
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, sort_keys=True))
    return 0 if report["status"] == "BROAD_EVIDENCE_ONLY" else 2


if __name__ == "__main__":
    raise SystemExit(main())
