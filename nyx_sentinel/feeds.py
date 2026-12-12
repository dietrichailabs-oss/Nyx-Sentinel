"""Atomic local feed admission; network fetching/enforcement not enabled in M0."""
from __future__ import annotations
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import tempfile
from .ranges import ListError, parse_list, RangeIndex
from .policy import AdmissionResult, validate_list

_ID = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")


def default_store() -> Path:
    if os.name == "nt":
        return Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "DietrichAILabs" / "NyxSentinel" / "feeds"
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "nyx-sentinel" / "feeds"


@dataclass(frozen=True)
class Feed:
    source_id: str
    format: str
    sha256: str
    updated_utc: str
    file: str
    provider: str
    license: str
    records: int


class FeedStore:
    """No automatic downloads, network calls, or firewall operations."""
    def __init__(self, root: Path | str | None = None):
        self.root = Path(root) if root is not None else default_store()

    def _path(self, source_id: str) -> Path:
        if not _ID.fullmatch(source_id):
            raise ListError("invalid source identifier")
        return self.root / f"{source_id}.json"

    def get(self, source_id: str) -> tuple[Feed, bytes]:
        path = self._path(source_id)
        meta = json.loads(path.read_text(encoding="utf-8"))
        feed = Feed(**meta)
        expected_file = f"{source_id}.{feed.sha256}.feed"
        if feed.file != expected_file:
            raise ListError("invalid feed metadata path")
        raw = (self.root / feed.file).read_bytes()
        if sha256(raw).hexdigest() != feed.sha256:
            raise ListError("feed checksum mismatch")
        return feed, raw

    def put(self, source_id: str, raw: bytes, *, fmt: str,
            provider: str = "manual import", license: str = "unverified") -> tuple[Feed, AdmissionResult]:
        """Validate all input before publishing a new manifest. Failed updates leave
        the previous manifest + content reachable. None of this applies rules.
        """
        path = self._path(source_id)
        if not provider.strip() or not license.strip():
            raise ListError("source and license metadata must be nonempty")
        records = parse_list(raw, fmt)
        verdict = validate_list(records)
        digest = sha256(raw).hexdigest()
        feed = Feed(source_id, fmt, digest,
                    datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    f"{source_id}.{digest}.feed", provider, license, len(records))
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        content_path = self.root / feed.file
        # Restore a damaged content-addressed file only with the exact bytes
        # that were just validated. Publish metadata only after content is sound.
        try:
            existing = content_path.read_bytes()
        except FileNotFoundError:
            existing = None
        if existing != raw:
            self._atomic(content_path, raw)
        self._atomic(path, json.dumps(asdict(feed), indent=2, sort_keys=True).encode("utf-8"))
        return feed, verdict

    def index(self, source_id: str) -> RangeIndex:
        feed, raw = self.get(source_id)
        parsed = parse_list(raw, feed.format)
        validate_list(parsed)
        return RangeIndex(parsed)

    @staticmethod
    def _atomic(path: Path, data: bytes) -> None:
        # Temp file in same directory so replace is atomic on both OSes.
        fd, name = tempfile.mkstemp(prefix=".sentinel-", dir=str(path.parent))
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, path)
        finally:
            if os.path.exists(name):
                os.unlink(name)
