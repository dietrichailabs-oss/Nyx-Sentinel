"""Independent implementations of public PeerGuardian/eMule list formats.

Supported: PeerGuardian P2P, binary P2B v1-v3, eMule DAT, IPv4/IPv6 CIDR.
No code is copied from PeerGuardian, PeerBlock, or their dependencies.
"""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from ipaddress import ip_address, ip_network
import re
import struct

MAX_BYTES = 64 * 1024 * 1024
MAX_RECORDS = 1_000_000
MAX_LABELS = 100_000
MAX_LINE_BYTES = 4096
MAX_LABEL_BYTES = 1024
P2B_MAGIC = b"\xff\xff\xff\xffP2B"
FEED_FORMATS = {"auto", "cidr", "p2p", "dat", "p2b"}


class ListError(ValueError):
    """A list is corrupt, unsupported, or fails validation."""


@dataclass(frozen=True, slots=True)
class RangeRecord:
    start: int
    end: int
    version: int
    label: str = ""
    action: str = "block"

    def __post_init__(self) -> None:
        if self.version not in (4, 6) or self.start < 0 or self.end < self.start:
            raise ListError("invalid address range")
        if self.end >= (1 << (32 if self.version == 4 else 128)):
            raise ListError("range exceeds address-family boundary")
        if self.action not in ("block", "allow"):
            raise ListError("invalid range action")


def _ipv4(text: str) -> int:
    # eMule allows zero-padded IPv4 octets, which ipaddress deliberately rejects.
    pieces = text.strip().split(".")
    if len(pieces) != 4 or any(not re.fullmatch(r"\d{1,3}", p) for p in pieces):
        raise ListError(f"invalid IPv4 address: {text!r}")
    octets = [int(p, 10) for p in pieces]
    if any(x > 255 for x in octets):
        raise ListError(f"invalid IPv4 address: {text!r}")
    return sum(n << (24 - 8 * i) for i, n in enumerate(octets))


def _range(start: str, end: str, *, label: str = "", action: str = "block", legacy: bool = False) -> RangeRecord:
    if legacy:
        return RangeRecord(_ipv4(start), _ipv4(end), 4, label, action)
    try:
        a, b = ip_address(start.strip()), ip_address(end.strip())
    except ValueError as exc:
        raise ListError(str(exc)) from exc
    if a.version != b.version:
        raise ListError("mixed IPv4/IPv6 endpoints")
    return RangeRecord(int(a), int(b), a.version, label, action)


def _decode(raw: bytes, *, legacy: bool) -> str:
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="strict")
    if legacy:
        try:
            return raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return raw.decode("latin-1", errors="strict")
    return raw.decode("utf-8", errors="strict")


def _check_size(raw: bytes) -> None:
    if not raw:
        raise ListError("empty list")
    if len(raw) > MAX_BYTES:
        raise ListError("file exceeds 64 MiB limit")


def _lines(raw: bytes, *, legacy: bool):
    try:
        body = _decode(raw, legacy=legacy)
    except UnicodeError as exc:
        raise ListError("unsupported text encoding") from exc
    for line_no, line in enumerate(body.splitlines(), 1):
        if len(line.encode("utf-8")) > MAX_LINE_BYTES:
            raise ListError(f"line {line_no}: line too long")
        clean = line.strip()
        if clean and not clean.startswith(("#", ";")):
            yield line_no, clean


def _parse_text(raw: bytes, fmt: str) -> tuple[RangeRecord, ...]:
    records = []
    for line_no, line in _lines(raw, legacy=fmt in ("p2p", "dat")):
        try:
            if fmt == "p2p":
                name, sep, ips = line.rpartition(":")
                if not sep or not name.strip() or "-" not in ips:
                    raise ListError("expected Label:IPv4-IPv4")
                start, end = ips.split("-", 1)
                item = _range(start, end, label=name.strip(), legacy=True)
            elif fmt == "dat":
                # DAT third field is filter level (0-127 block, 128-255 allow).
                cols = [x.strip() for x in line.split(",", 3)]
                if len(cols) < 2 or len(cols) > 4:
                    raise ListError("expected start, end, [level], [label]")
                level = int(cols[2]) if len(cols) >= 3 and cols[2] else 100
                if not 0 <= level <= 255:
                    raise ListError("filter level outside 0..255")
                label = cols[3] if len(cols) == 4 else ""
                item = _range(cols[0], cols[1], label=label,
                              action="allow" if level >= 128 else "block", legacy=True)
            else:
                token = line.split("#", 1)[0].strip().split()[0]
                network = ip_network(token, strict=False)
                item = RangeRecord(int(network.network_address), int(network.broadcast_address),
                                   network.version, label="CIDR")
            if len(item.label.encode("utf-8")) > MAX_LABEL_BYTES:
                raise ListError("label exceeds 1024 bytes")
            records.append(item)
            if len(records) > MAX_RECORDS:
                raise ListError("list exceeds 1,000,000 records")
        except (ListError, ValueError, IndexError) as exc:
            raise ListError(f"line {line_no}: {exc}") from exc
    if not records:
        raise ListError("no usable list records")
    return tuple(records)


def _parse_p2b(raw: bytes) -> tuple[RangeRecord, ...]:
    if len(raw) < 8 or raw[:7] != P2B_MAGIC:
        raise ListError("invalid P2B header")
    ver = raw[7]
    if ver not in (1, 2, 3):
        raise ListError("unsupported P2B version (only 1-3)")
    pos = 8

    def u32() -> int:
        nonlocal pos
        if len(raw) - pos < 4:
            raise ListError("truncated P2B integer")
        value = struct.unpack_from(">I", raw, pos)[0]
        pos += 4
        return value

    def label() -> str:
        nonlocal pos
        end = raw.find(b"\x00", pos, min(len(raw), pos + MAX_LABEL_BYTES + 1))
        if end == -1:
            raise ListError("unterminated or oversized P2B label")
        enc = "latin-1" if ver == 1 else "utf-8"
        try:
            result = raw[pos:end].decode(enc, errors="strict")
        except UnicodeError as exc:
            raise ListError("invalid P2B label encoding") from exc
        pos = end + 1
        return result

    records: list[RangeRecord] = []
    if ver == 3:
        count = u32()
        if count > MAX_LABELS:
            raise ListError("too many P2B labels")
        labels = [label() for _ in range(count)]
        n_ranges = u32()
        if n_ranges > MAX_RECORDS or n_ranges * 12 != len(raw) - pos:
            raise ListError("invalid P2Bv3 range count/length")
        for _ in range(n_ranges):
            idx, start, end = u32(), u32(), u32()
            if idx >= len(labels):
                raise ListError("P2B label index out of bounds")
            records.append(RangeRecord(start, end, 4, labels[idx]))
    else:
        while pos < len(raw):
            if len(records) >= MAX_RECORDS:
                raise ListError("too many P2B ranges")
            caption = label()
            records.append(RangeRecord(u32(), u32(), 4, caption))
    if not records:
        raise ListError("no P2B ranges")
    return tuple(records)


def parse_list(raw: bytes, fmt: str = "auto") -> tuple[RangeRecord, ...]:
    """Parse a blocklist, strictly rejecting malformed or ambiguous rows."""
    _check_size(raw)
    if fmt not in FEED_FORMATS:
        raise ListError(f"unknown format {fmt!r}")
    if fmt == "auto":
        if raw.startswith(P2B_MAGIC):
            fmt = "p2b"
        else:
            try:
                _, example = next(_lines(raw, legacy=True))
            except StopIteration:
                raise ListError("empty text list") from None
            fmt = "dat" if "," in example else "p2p" if ":" in example and "-" in example else "cidr"
    return _parse_p2b(raw) if fmt == "p2b" else _parse_text(raw, fmt)


class RangeIndex:
    """Fast address lookups preserving overlapping list labels and actions."""
    def __init__(self, records: tuple[RangeRecord, ...] | list[RangeRecord]):
        self._by_family: dict[int, tuple[list[int], list[int], list[RangeRecord]]] = {}
        for family in (4, 6):
            items = sorted((x for x in records if x.version == family), key=lambda x: (x.start, x.end))
            starts: list[int] = []
            max_ends: list[int] = []
            high = -1
            for item in items:
                starts.append(item.start)
                high = max(high, item.end)
                max_ends.append(high)
            self._by_family[family] = (starts, max_ends, items)

    def lookup(self, address: str) -> tuple[RangeRecord, ...]:
        addr = ip_address(address)
        starts, max_ends, items = self._by_family[addr.version]
        pos = bisect_right(starts, int(addr)) - 1
        found: list[RangeRecord] = []
        while pos >= 0 and max_ends[pos] >= int(addr):
            if items[pos].end >= int(addr):
                found.append(items[pos])
            pos -= 1
        return tuple(found)
