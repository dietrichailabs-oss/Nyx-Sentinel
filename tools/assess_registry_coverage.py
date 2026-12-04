"""Fetch authoritative RIR snapshots and compare broad CN/RU/US provider CIDRs.

HTTPS provenance and exact digests, not signature authentication. No raw
registry records or opaque organization IDs are exported. No activation.
"""
from __future__ import annotations

import argparse
import json
from hashlib import sha256
from pathlib import Path
from urllib.request import build_opener, HTTPRedirectHandler, Request

from nyx_sentinel.country import CountryError, download_country, parse_country
from nyx_sentinel.registry_coverage import (
    MAX_REGISTRY_BYTES, parse_snapshot, broad_prefix_evidence,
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



def assess_country(raw: bytes, code: str, snapshots: tuple) -> dict:
    """Bind corroboration and unchanged strict admission to the same bytes.

    Independent results: a registration match cannot admit a rejected feed.
    No staging, subset creation, or change to a country admission ceiling.
    """
    digest = sha256(raw).hexdigest()
    try:
        evidence = broad_prefix_evidence(raw, code, snapshots)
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
    for registry, url in SOURCES.items():
        entry = {"url": url}
        report["registries"][registry] = entry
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
    for code in ("CN", "RU", "US"):
        try:
            report["countries"].append(assess_country(
                download_country(code, timeout=30), code, tuple(snapshots)))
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
