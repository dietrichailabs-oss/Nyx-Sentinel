"""Country IP list admission, provenance, and staged policy -- NOT enforcement.

Country data is approximate routing/registration information, never proof of
malicious activity or the physical location of a person. No network access is
performed unless the caller explicitly invokes download_country().
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from ipaddress import IPv4Network, IPv6Network, collapse_addresses, ip_network
import json
import os
from pathlib import Path
import re
import tempfile
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from .countries_data import COUNTRIES
from .enforcement import BlockPlan, build_plan
from .policy import PROTECTED_V4, PROTECTED_V6
from .ranges import ListError, RangeIndex, RangeRecord

PROVIDER = "ipverse/geo-ip-blocks"
PROVIDER_LICENSE = "CC0-1.0"
SOURCE_ROOT = "https://raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country"
MAX_DOWNLOAD_BYTES = 32 * 1024 * 1024
MAX_PREFIXES_PER_COUNTRY = 500_000
SCHEMA_VERSION = 1
CODE = re.compile(r"[A-Z]{2}\Z")


class CountryError(ListError):
    """Country list or staged policy failed validation."""


@dataclass(frozen=True)
class CountryFeed:
    code: str
    name: str
    ipv4: tuple[str, ...]
    ipv6: tuple[str, ...]
    discarded: int
    retrieved_utc: str
    digest: str
    source: str

    @property
    def count(self) -> int:
        return len(self.ipv4) + len(self.ipv6)

    def index(self) -> RangeIndex:
        """Lookup-only index; matching has no effect on operating-system rules."""
        records: list[RangeRecord] = []
        for cidr in (*self.ipv4, *self.ipv6):
            net = ip_network(cidr, strict=True)
            records.append(RangeRecord(int(net.network_address),
                                       int(net.broadcast_address), net.version,
                                       f"Country registration: {self.name} ({self.code})"))
        return RangeIndex(records)


def check_code(code: str) -> str:
    if not isinstance(code, str):
        raise CountryError("country code must be two letters")
    code = code.upper()
    if not CODE.fullmatch(code) or code not in COUNTRIES:
        raise CountryError("unsupported ISO 3166-1 alpha-2 country code")
    return code


def source_url(code: str) -> str:
    code = check_code(code).lower()
    return f"{SOURCE_ROOT}/{code}/{code}.json"


def _pairs_without_duplicates(pairs):
    out = {}
    for name, value in pairs:
        if name in out:
            raise CountryError(f"duplicate JSON key: {name}")
        out[name] = value
    return out


def _protected_subtract(network):
    """Remove protected address ranges rather than ever stage a local block.

    Large provider blocks can straddle reserved ranges. Subtract the protected
    networks, keeping only remaining globally routed fragments.
    """
    pending = [network]
    for protected in PROTECTED_V4 if network.version == 4 else PROTECTED_V6:
        next_pending = []
        for item in pending:
            if not item.overlaps(protected):
                next_pending.append(item)
            elif item.subnet_of(protected):
                pass
            elif protected.subnet_of(item):
                next_pending.extend(item.address_exclude(protected))
        pending = next_pending
    return tuple(item for item in pending if item.is_global)


def parse_country(raw: bytes, code: str, *, retrieved_utc: str | None = None) -> CountryFeed:
    """Validate ipverse country JSON before it can enter the local catalogue.

    Reject unknown country identity, duplicate keys, broad /0-style networks,
    malformed/oversized sources, and mixed-family fields. Safely omit local
    and reserved records. The caller must review any discarded ranges.
    """
    code = check_code(code)
    if not raw or len(raw) > MAX_DOWNLOAD_BYTES:
        raise CountryError("country download missing or exceeds 32 MiB")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs_without_duplicates)
    except (ValueError, UnicodeError) as exc:
        raise CountryError(f"invalid country JSON: {exc}") from exc
    if not isinstance(data, dict) or data.get("countryCode") != code:
        raise CountryError("country code in file does not match selected country")
    prefix_data = data.get("prefixes")
    if not isinstance(prefix_data, dict):
        raise CountryError("missing prefixes object")
    original = 0
    discarded = 0
    filtered: dict[int, list] = {4: [], 6: []}
    for family, key in ((4, "ipv4"), (6, "ipv6")):
        values = prefix_data.get(key)
        if not isinstance(values, list):
            raise CountryError(f"{key} must be a list")
        original += len(values)
        if original > MAX_PREFIXES_PER_COUNTRY:
            raise CountryError("country list exceeds 500,000 prefixes")
        for ix, text in enumerate(values, 1):
            if not isinstance(text, str) or len(text) > 65:
                raise CountryError(f"{key} record {ix} is not a valid CIDR string")
            try:
                network = ip_network(text, strict=True)
            except ValueError as exc:
                raise CountryError(f"{key} record {ix}: {exc}") from exc
            if network.version != family:
                raise CountryError(f"{key} record {ix} has wrong address family")
            if network.prefixlen < (8 if family == 4 else 28):
                raise CountryError(f"{key} record {ix} is dangerously broad")
            safely_routed = _protected_subtract(network)
            if not safely_routed:
                discarded += 1
            filtered[family].extend(safely_routed)
    if original == 0:
        raise CountryError("country list is empty")
    v4 = tuple(str(net) for net in collapse_addresses(filtered[4]))
    v6 = tuple(str(net) for net in collapse_addresses(filtered[6]))
    if not v4 and not v6:
        raise CountryError("no globally routed prefixes survived validation")
    if len(v4) + len(v6) > MAX_PREFIXES_PER_COUNTRY:
        raise CountryError("safe country list still exceeds prefix limit")
    # Adjacent ranges can collapse into broader blocks: ensure not /0-style.
    for cidr in (*v4, *v6):
        net = ip_network(cidr)
        if net.prefixlen < (8 if net.version == 4 else 28):
            raise CountryError("country list has dangerously broad merged prefix")
    name = data.get("country")
    if not isinstance(name, str) or not name.strip() or len(name) > 128:
        name = COUNTRIES[code]
    # JSON escape sequences may decode to lone surrogates, which cannot be
    # stored as UTF-8 or displayed reliably by the desktop.
    try:
        name.encode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise CountryError("country name is not valid Unicode") from exc
    digest = sha256(raw).hexdigest()
    return CountryFeed(code=code, name=name.strip(), ipv4=v4, ipv6=v6,
                       discarded=discarded,
                       retrieved_utc=retrieved_utc or datetime.now(timezone.utc).isoformat(timespec="seconds"),
                       digest=digest, source=source_url(code))


class _NoExternalRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlsplit(newurl)
        if parsed.scheme != "https" or parsed.hostname != "raw.githubusercontent.com":
            raise CountryError("download tried to redirect outside trusted HTTPS source")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download_country(code: str, *, timeout: float = 12.0) -> bytes:
    """Explicit opt-in HTTPS fetch of public list; sends no local network data."""
    url = source_url(code)
    req = Request(url, headers={"User-Agent": "NyxSentinel-M0.2/0.0.3",
                                "Accept": "application/json", "Accept-Encoding": "identity"})
    opener = build_opener(_NoExternalRedirect())
    with opener.open(req, timeout=timeout) as response:
        if response.status != 200:
            raise CountryError(f"download returned HTTP {response.status}")
        declared = response.headers.get("Content-Length")
        if declared is not None and int(declared) > MAX_DOWNLOAD_BYTES:
            raise CountryError("country file too large")
        raw = response.read(MAX_DOWNLOAD_BYTES + 1)
        if len(raw) > MAX_DOWNLOAD_BYTES:
            raise CountryError("country file exceeds limit")
        return raw


def default_country_store() -> Path:
    if os.name == "nt":
        root = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "DietrichAILabs" / "NyxSentinel"
    else:
        root = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "nyx-sentinel"
    return root / "countries"


def _atomic_json(path: Path, content: dict) -> None:
    """Atomic replacement for a single policy or feed file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".sentinel-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            os.chmod(temp, 0o600)
            json.dump(content, stream, separators=(",", ":"), ensure_ascii=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


@contextmanager
def _selection_lock(path: Path):
    """Nonblocking writer lock on a stable per-store file, released by the OS."""
    path.parent.mkdir(parents=True, exist_ok=True)
    # Never unlink this file: cooperating processes must lock the same inode.
    with path.open("a+b") as lock:
        lock.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise CountryError("Staged selection is busy in another session. Reopen the preview and retry.") from exc
        # Closing the descriptor releases the lock, including process exit.
        # Do not let a redundant explicit unlock mask a successful commit.
        yield


class CountryStore:
    """Validated local cache and *inactive* desired selection; no firewall writes."""
    def __init__(self, directory: str | Path | None = None):
        self.directory = Path(directory) if directory is not None else default_country_store()

    def _path(self, code: str) -> Path:
        return self.directory / (check_code(code).lower() + ".json")

    def put(self, code: str, raw: bytes) -> CountryFeed:
        feed = parse_country(raw, code)  # validate BEFORE changing last known good
        content = {
            "schema": SCHEMA_VERSION, "code": feed.code, "name": feed.name,
            "ipv4": feed.ipv4, "ipv6": feed.ipv6,
            "discarded": feed.discarded, "retrieved_utc": feed.retrieved_utc,
            "source": feed.source, "license": PROVIDER_LICENSE,
            "sha256_original": feed.digest,
        }
        content["sha256_canonical"] = _canonical_digest(content)
        _atomic_json(self._path(code), content)
        return feed

    def get(self, code: str) -> CountryFeed:
        path = self._path(code)
        try:
            if path.stat().st_size > MAX_DOWNLOAD_BYTES * 2:
                raise CountryError("cached country file exceeds safe size")
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError) as exc:
            raise CountryError(f"no valid cached feed for {code}: {exc}") from exc
        if not isinstance(record, dict) or record.get("schema") != SCHEMA_VERSION or record.get("code") != check_code(code):
            raise CountryError("cached country record has wrong identity/schema")
        if record.get("source") != source_url(code) or record.get("license") != PROVIDER_LICENSE:
            raise CountryError("cached country provenance is invalid")
        try:
            checksum = _canonical_digest(record)
        except UnicodeError as exc:
            raise CountryError("cached country record is not valid Unicode") from exc
        if record.get("sha256_canonical") != checksum:
            raise CountryError("cached country record failed checksum")
        # A checksum detects accidental edits, not authenticity or schema validity.
        # Reject malformed metadata before the desktop formats or indexes it.
        name = record.get("name")
        discarded = record.get("discarded")
        retrieved = record.get("retrieved_utc")
        digest = record.get("sha256_original")
        if (not isinstance(name, str) or not name.strip() or len(name) > 128
                or type(discarded) is not int or not 0 <= discarded <= MAX_PREFIXES_PER_COUNTRY
                or not isinstance(retrieved, str) or not 0 < len(retrieved) <= 64
                or not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest)):
            raise CountryError("cached country metadata is invalid")
        # Canonical prefixes were all strictly validated on admission. Recheck
        # structural type and address properties before using after disk load.
        if not isinstance(record.get("ipv4"), list) or not isinstance(record.get("ipv6"), list):
            raise CountryError("cached country prefix arrays missing")
        total = len(record["ipv4"]) + len(record["ipv6"])
        if not 0 < total <= MAX_PREFIXES_PER_COUNTRY:
            raise CountryError("cached country size invalid")
        for family, key in ((4, "ipv4"), (6, "ipv6")):
            for prefix in record[key]:
                if not isinstance(prefix, str) or len(prefix) > 65:
                    raise CountryError("invalid cached prefix")
                try:
                    net = ip_network(prefix, strict=True)
                except ValueError as exc:
                    raise CountryError(f"invalid cached prefix: {exc}") from exc
                if net.version != family or net.prefixlen < (8 if family == 4 else 28) or not net.is_global:
                    raise CountryError("cached prefix is non-global or dangerously broad")
                if _protected_subtract(net) != (net,):
                    raise CountryError("cached prefix overlaps protected networks")
        return CountryFeed(code=record["code"], name=record["name"],
                           ipv4=tuple(record["ipv4"]), ipv6=tuple(record["ipv6"]),
                           discarded=record["discarded"], retrieved_utc=record["retrieved_utc"],
                           digest=record["sha256_original"], source=record["source"])

    def refresh(self, code: str) -> CountryFeed:
        """Synchronous; run from worker thread in a GUI. Old cache survives error."""
        return self.put(code, download_country(code))

    def staged(self) -> tuple[str, ...]:
        path = self.directory / "staged.json"
        if not path.exists():
            return ()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or data.get("schema") != SCHEMA_VERSION:
                raise ValueError("wrong schema")
            if data.get("active") is not False or data.get("mode") != "monitor_only":
                raise ValueError("staged selection must be inactive monitor-only")
            codes = data["countries"]
            if not isinstance(codes, list) or len(codes) > 249:
                raise ValueError("invalid staged list")
            distinct = tuple(sorted({check_code(c) for c in codes}))
            if len(distinct) != len(codes):
                raise ValueError("duplicate country")
            return distinct
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise CountryError(f"staged policy is invalid: {exc}") from exc

    def load_indexes(self, codes) -> dict[str, RangeIndex]:
        """Build a complete lookup-only snapshot; never publish partial results."""
        return {code: self.get(code).index() for code in sorted(codes)}

    def set_staged(self, codes: list[str] | tuple[str, ...], *,
                   expected_codes: tuple[str, ...] | None = None) -> tuple[str, ...]:
        distinct = tuple(sorted({check_code(c) for c in codes}))
        expected = (None if expected_codes is None else
                    tuple(sorted({check_code(c) for c in expected_codes})))
        # Validate before taking the writer lock; large cached feeds can be slow.
        # The selection comparison and replace must occur inside the same lock.
        for code in distinct:
            self.get(code)
        try:
            with _selection_lock(self.directory / "staged.lock"):
                if expected is not None and self.staged() != expected:
                    raise CountryError("Staged selection changed in another session. Close and reopen the preview before retrying.")
                _atomic_json(self.directory / "staged.json", {
                    "schema": SCHEMA_VERSION, "countries": distinct,
                    "active": False, "mode": "monitor_only",
                    "updated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                })
        except OSError as exc:
            raise CountryError("Unable to save staged selection. Check local storage access and retry.") from exc
        return distinct


    def compile_staged(self, *, essential, directions, lease_seconds, exceptions=(),
                       local_records=(), expected_codes=None) -> CountryPlan:
        """Compile the exact selected local feeds into the shared bounded policy.

        No download, elevation, file write or activation. Essential endpoint
        inventory and direction/lease selection must be provided explicitly.
        The privileged service must independently validate the policy and
        bind approval to its digest; cache checksums are not authentication.
        """
        codes = self.staged()
        if expected_codes is not None and codes != expected_codes:
            raise CountryError("staged country selection changed; reopen the policy draft")
        if not codes:
            raise CountryError("no staged country selection")
        provenance = []

        def records():
            for code in codes:
                feed = self.get(code)
                if not isinstance(feed.digest, str) or not re.fullmatch(r"[a-f0-9]{64}", feed.digest):
                    raise CountryError("invalid cached source digest")
                provenance.append((code, feed.digest))
                for prefix in (*feed.ipv4, *feed.ipv6):
                    net = ip_network(prefix, strict=True)
                    yield RangeRecord(int(net.network_address),
                                      int(net.broadcast_address), net.version)
            yield from local_records

        plan = build_plan(records(), essential=essential, exceptions=exceptions,
                          directions=directions, lease_seconds=lease_seconds)
        return CountryPlan(plan, tuple(provenance))


@dataclass(frozen=True)
class CountryPlan:
    """Immutable plan and source inventory for review; never activation proof.

    The source digests are cached provenance, not authenticated provider claims.
    The shared BlockPlan digest binds the exact effective policy.
    """
    plan: BlockPlan
    sources: tuple[tuple[str, str], ...]


def _canonical_digest(record: dict) -> str:
    fields = ("schema", "code", "name", "ipv4", "ipv6", "discarded", "retrieved_utc", "source", "license", "sha256_original")
    data = {name: record.get(name) for name in fields}
    return sha256(json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
