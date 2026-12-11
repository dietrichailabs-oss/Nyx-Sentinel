"""Country allocation corroboration, separate from threat-feed admission.

This module supplies exact interval evidence, not geographic proof, a trusted
policy token or authorization to widen any existing enforcement limits.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import date, datetime, timezone
from hashlib import sha256
from ipaddress import ip_address, ip_network, collapse_addresses
import json
import re

from .country import check_code, MAX_DOWNLOAD_BYTES, MAX_PREFIXES_PER_COUNTRY, _pairs_without_duplicates

REGISTRIES = frozenset(("afrinic", "apnic", "arin", "lacnic", "ripencc"))
MAX_REGISTRY_BYTES = 64 * 1024 * 1024
MAX_REGISTRY_ROWS = 1_000_000
KINDS = {"ipv4", "ipv6", "asn"}
ADMITTED = {"allocated", "assigned"}


@dataclass(frozen=True, slots=True)
class Allocation:
    family: int
    start: int
    end: int
    country: str
    status: str


@dataclass(frozen=True, slots=True)
class Snapshot:
    registry: str
    end_date: date
    digest: str
    records: tuple[Allocation, ...]


def parse_snapshot(raw: bytes, registry: str, *, today: date | None = None) -> Snapshot:
    """Parse one complete recent RIR file; ignore opaque organization IDs."""
    if registry not in REGISTRIES or not 0 < len(raw) <= MAX_REGISTRY_BYTES:
        raise ValueError("invalid registry or byte budget")
    today = today or datetime.now(timezone.utc).date()
    lines = (line.strip() for line in raw.decode("ascii").splitlines())
    fields = (line.split("|") for line in lines if line and not line.startswith("#"))
    header = next(fields, [])
    if len(header) != 7 or header[0] not in ("2", "2.3") or header[1] != registry:
        raise ValueError("registry header mismatch")
    expected = int(header[3])
    if not 0 < expected <= MAX_REGISTRY_ROWS:
        raise ValueError("registry record budget")
    end = datetime.strptime(header[5], "%Y%m%d").date()
    if not 0 <= (today - end).days <= 4:
        raise ValueError("registry snapshot stale or future")
    summaries = {}
    counts = Counter()
    rows = []
    for cols in fields:
        if len(cols) == 6 and cols[-1] == "summary":
            if (cols[0] != registry or cols[1] != "*" or cols[3] != "*"
                    or cols[2] not in KINDS or cols[2] in summaries or counts):
                raise ValueError("invalid registry summary")
            summaries[cols[2]] = int(cols[4])
            continue
        if len(cols) < 7 or cols[0] != registry or cols[2] not in KINDS:
            raise ValueError("invalid registry record")
        _, cc, kind, start, value, _, status = cols[:7]
        counts[kind] += 1
        if sum(counts.values()) > expected:
            raise ValueError("registry record count overflow")
        if kind == "asn":
            continue
        family = 4 if kind == "ipv4" else 6
        addr = ip_address(start)
        if addr.version != family:
            raise ValueError("registry family mismatch")
        # APNIC can publish address records without a canonical country code.
        # Keep their exact intervals and counts as unknown, never as positive
        # evidence. An unknown intersecting a candidate must refuse proof.
        # Do not silently skip records or guess a country from the registry.
        cc = cc.strip()
        if status in ADMITTED and not re.fullmatch(r"[A-Z]{2}", cc):
            if registry != "apnic":
                raise ValueError("invalid allocation country")
            cc = ""
        n = int(value)
        lo = int(addr)
        if family == 4:
            if not 0 < n <= (1 << 32) - lo:
                raise ValueError("invalid IPv4 allocation size")
            hi = lo + n - 1
        else:
            net = ip_network(f"{addr}/{n}", strict=True)
            hi = int(net.broadcast_address)
        rows.append(Allocation(family, lo, hi, cc, status))
    if sum(counts.values()) != expected or dict(counts) != {k: v for k, v in summaries.items() if v}:
        raise ValueError("registry count/summary mismatch")
    return Snapshot(registry, end, sha256(raw).hexdigest(), tuple(rows))


def _prove(net, country: str, rows: tuple[Allocation, ...]) -> str:
    """Require exactly one allocated/assigned owner per address, no holes.

    Do not merge overlapping registry claims, even if they agree on country.
    A transfer-window overlap is ambiguous and must fail closed.
    """
    lo, hi = int(net.network_address), int(net.broadcast_address)
    overlaps = sorted(((max(lo, r.start), min(hi, r.end), r)
                       for r in rows if r.family == net.version and r.start <= hi and r.end >= lo),
                      key=lambda x: (x[0], x[1]))
    cursor = lo
    for start, end, row in overlaps:
        if start < cursor:
            return "AMBIGUOUS_OVERLAP"
        if start > cursor:
            return "UNCOVERED"
        if not row.country or row.country != country or row.status not in ADMITTED:
            return "CONFLICT_OR_UNALLOCATED"
        cursor = end + 1
    return "CORROBORATED_REGISTRATION" if cursor == hi + 1 else "UNCOVERED"


def _failure_address_counts(net, country: str, rows: tuple[Allocation, ...]) -> dict:
    """Aggregate all failure causes, not just the first failing interval.

    Diagnostic only: a matching address inside a failed prefix is still
    excluded from the qualified union. Never emit sub-prefixes or policy data.
    Overlaps take precedence over individual record classifications.
    """
    categories = ("matching_registration", "uncovered", "ambiguous_overlap",
                  "other_country", "unknown_country", "not_allocated_or_assigned")
    counts = dict.fromkeys(categories, 0)
    lo, stop = int(net.network_address), int(net.broadcast_address) + 1
    events = {lo: Counter(), stop: Counter()}
    for row in rows:
        if row.family != net.version or row.start >= stop or row.end < lo:
            continue
        category = ("not_allocated_or_assigned" if row.status not in ADMITTED else
                    "unknown_country" if not row.country else
                    "other_country" if row.country != country else
                    "matching_registration")
        start, end = max(lo, row.start), min(stop, row.end + 1)
        events.setdefault(start, Counter())[category] += 1
        events.setdefault(end, Counter())[category] -= 1
    active = Counter()
    cursor = lo
    for point in sorted(events):
        total = sum(active.values())
        if point > cursor:
            category = ("uncovered" if total == 0 else
                        "ambiguous_overlap" if total > 1 else
                        next(k for k, v in active.items() if v == 1))
            counts[category] += point - cursor
        active.update(events[point])
        if any(v < 0 for v in active.values()):
            raise ValueError("registry diagnostic event mismatch")
        cursor = point
    if sum(active.values()) or sum(counts.values()) != net.num_addresses:
        raise ValueError("registry diagnostic coverage mismatch")
    return {key: str(value) for key, value in counts.items()}


def broad_prefix_evidence(raw: bytes, country: str, snapshots: tuple[Snapshot, ...], *,
                          report_unavailable: bool = False) -> dict:
    """Inspect raw AND collapsed provider coverage without authorizing it.

    No splitting to evade prefix limits. Retain the original provider digest
    and exact unmodified union sizes; existing protected/essential subtraction,
    aggregate caps and policy compilation still apply separately.
    """
    country = check_code(country)
    registry_error = None
    if len(snapshots) != len(REGISTRIES) or {s.registry for s in snapshots} != REGISTRIES:
        registry_error = "all five distinct RIR snapshots required"
    elif (max(s.end_date for s in snapshots) - min(s.end_date for s in snapshots)).days > 2:
        registry_error = "registry snapshot dates too far apart"
    if registry_error and not report_unavailable:
        raise ValueError(registry_error)
    if not 0 < len(raw) <= MAX_DOWNLOAD_BYTES:
        raise ValueError("provider byte budget")
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs_without_duplicates)
    if data["countryCode"] != country:
        raise ValueError("provider country mismatch")
    networks = {4: [], 6: []}
    for family, key in ((4, "ipv4"), (6, "ipv6")):
        values = data["prefixes"][key]
        if not isinstance(values, list) or len(values) > MAX_PREFIXES_PER_COUNTRY:
            raise ValueError("provider prefix budget")
        for value in values:
            if not isinstance(value, str) or len(value) > 65:
                raise ValueError("provider prefix type")
            net = ip_network(value, strict=True)
            if net.version != family:
                raise ValueError("provider family mismatch")
            networks[family].append(net)
    count = sum(map(len, networks.values()))
    if not 0 < count <= MAX_PREFIXES_PER_COUNTRY:
        raise ValueError("provider aggregate prefix budget")
    # An incomplete registry set can describe provider coverage only; never
    # attempt positive proof using partial or incompatible registry evidence.
    rows = () if registry_error else tuple(r for s in snapshots for r in s.records)
    checks = []
    union_sizes = {}
    partition = {}
    for family, items in networks.items():
        union = tuple(collapse_addresses(items))
        union_sizes[str(family)] = str(sum(n.num_addresses for n in union))
        broad = {n for n in (*items, *union) if n.prefixlen < (8 if family == 4 else 28)}
        if len(broad) > 1024:
            raise ValueError("broad evidence work budget")
        outcomes = {}
        for net in sorted(broad):
            outcomes[net] = ("REGISTRY_EVIDENCE_UNAVAILABLE" if registry_error
                             else _prove(net, country, rows))
            checks.append({"prefix": str(net), "addresses": str(net.num_addresses),
                           "result": outcomes[net]})
        # The canonical provider union is disjoint. Partition it without
        # splitting a failed broad prefix into smaller admissible prefixes.
        # A passed nested raw prefix cannot hide its failed union parent.
        # Narrow ranges are explicitly NOT independently assessed here.
        qualified, refused, narrow = [], [], []
        for net in union:
            if net not in broad:
                narrow.append(net)
            elif outcomes[net] == "CORROBORATED_REGISTRATION":
                qualified.append(net)
            else:
                refused.append(net)
        def summary(items, *, disclose):
            entry = {"prefix_count": len(items),
                     "addresses": str(sum(n.num_addresses for n in items)),
                     "canonical_sha256": sha256(
                         "".join(str(n) + "\\n" for n in items).encode("ascii")).hexdigest()}
            if disclose:
                entry["prefixes"] = [str(n) for n in items]
            return entry
        partition[str(family)] = {
            "corroborated_broad": summary(qualified, disclose=True),
            "unverified_broad": summary(refused, disclose=True),
            "narrow_not_assessed": summary(narrow, disclose=False),
        }
        # Only failed canonical broad prefixes, so counts never double-count
        # nested raw checks. Do not assess partial registry snapshots.
        partition[str(family)]["unverified_broad"]["failure_address_counts"] = (
            None if registry_error else {
                str(net): _failure_address_counts(net, country, rows)
                for net in refused
            })
        if sum(int(entry["addresses"]) for entry in partition[str(family)].values()) != int(union_sizes[str(family)]):
            raise ValueError("provider partition coverage mismatch")
    return {"country": country, "source_sha256": sha256(raw).hexdigest(),
            "raw_prefix_count": count, "raw_union_addresses": union_sizes,
            "broad_checks": checks,
            "disjoint_provider_union_partition": partition,
            "registry_evidence_error": registry_error,
            "status": ("NOT_CORROBORATED" if registry_error else
                       "CORROBORATED_BROAD_ONLY" if checks and all(
                           c["result"] == "CORROBORATED_REGISTRATION" for c in checks)
                       else "NOT_CORROBORATED" if checks else "NO_BROAD_PREFIXES"),
            "scope": "registry allocation only; no geographic, policy or native qualification"}
