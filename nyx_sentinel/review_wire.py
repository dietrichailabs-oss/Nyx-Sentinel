"""Shared bounded review wire codec; no listener, service or native backend."""
from dataclasses import dataclass
import json
import re
import secrets
import struct
from .enforcement import MAX_PREFIXES, MIN_LEASE, MAX_LEASE

MAX_MESSAGE = 4096

class AdmissionError(ValueError):
    pass

def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise AdmissionError('duplicate JSON field')
        result[key] = value
    return result

_HEX = re.compile(r'[a-f0-9]{64}')
_FIELDS = frozenset({'state', 'digest', 'challenge', 'prefix_count', 'lease_seconds',
                     'mode', 'firewall_active', 'traffic_verified'})


def _read_exact(sock, count):
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise AdmissionError('truncated frame')
        data.extend(chunk)
    return bytes(data)


def read_frame(sock):
    length, = struct.unpack('!I', _read_exact(sock, 4))
    if not 0 < length <= MAX_MESSAGE:
        raise AdmissionError('invalid frame length')
    return _read_exact(sock, length)


def write_frame(sock, obj):
    raw = json.dumps(obj, separators=(',', ':'), ensure_ascii=True).encode('ascii')
    if not 0 < len(raw) <= MAX_MESSAGE:
        raise AdmissionError('invalid response length')
    sock.sendall(struct.pack('!I', len(raw)) + raw)


@dataclass(frozen=True)
class ReviewResult:
    state: str
    digest: str
    prefix_count: int
    lease_seconds: int
    challenge: str | None = None


def parse_response(raw, *, digest, expected_state, previous=None):
    try:
        obj = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_pairs)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise AdmissionError('malformed service response') from exc
    if type(obj) is not dict or obj.keys() != _FIELDS:
        raise AdmissionError('unexpected service response fields')
    if (obj['mode'] != 'OFFLINE_REVIEW_ONLY' or obj['firewall_active'] is not False
            or obj['traffic_verified'] is not False):
        raise AdmissionError('unexpected service mode or enforcement claim')
    if obj['state'] != expected_state:
        raise AdmissionError('unexpected service state')
    if (type(obj['digest']) is not str or not _HEX.fullmatch(obj['digest'])
            or not secrets.compare_digest(obj['digest'], digest)):
        raise AdmissionError('service policy digest mismatch')
    count, lease = obj['prefix_count'], obj['lease_seconds']
    if type(count) is not int or not 0 <= count <= MAX_PREFIXES:
        raise AdmissionError('invalid prefix count')
    if type(lease) is not int or not MIN_LEASE <= lease <= MAX_LEASE:
        raise AdmissionError('invalid lease')
    challenge = obj['challenge']
    if expected_state == 'READY_FOR_REVIEW':
        if type(challenge) is not str or not _HEX.fullmatch(challenge):
            raise AdmissionError('invalid service challenge')
    elif challenge is not None:
        raise AdmissionError('consumed challenge returned')
    if previous is not None and (count, lease) != (previous.prefix_count, previous.lease_seconds):
        raise AdmissionError('service metadata changed during session')
    return ReviewResult(expected_state, digest, count, lease, challenge)


