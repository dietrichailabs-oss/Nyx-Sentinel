"""Strict, bounded, review-only client for the authenticated local broker.

No activation, elevation, auto-discovery, fallback or network transport.
The caller supplies the expected semantic digest from an independent review.
"""
from __future__ import annotations
from dataclasses import dataclass
import json
import re
import secrets
import time
from .enforcement import MAX_PREFIXES, MIN_LEASE, MAX_LEASE
from .lab_control import _unique_pairs
from .review_broker import connect_review, _BoundedSocket, _identity
from .service_admission import AdmissionError, read_frame, write_frame

_HEX = re.compile(r'[a-f0-9]{64}')
_FIELDS = frozenset({'state', 'digest', 'challenge', 'prefix_count', 'lease_seconds',
                     'mode', 'firewall_active', 'traffic_verified'})


@dataclass(frozen=True)
class ReviewEndpoint:
    directory: str
    service_uid: int
    client_gid: int
    digest: str

    def __post_init__(self):
        from pathlib import Path
        if type(self.directory) is not str or not Path(self.directory).is_absolute():
            raise AdmissionError('explicit absolute local service directory required')
        _identity(self.service_uid)
        _identity(self.client_gid)
        if type(self.digest) is not str or not _HEX.fullmatch(self.digest):
            raise AdmissionError('independently approved lowercase SHA-256 required')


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


def _exchange(stream, request, *, endpoint, state, previous=None):
    write_frame(stream, request)
    return parse_response(read_frame(stream), digest=endpoint.digest, expected_state=state,
                          previous=previous)


def _run_review_client(endpoint, *, exercise_review=False, timeout=1.5, check=None):
    """Status-only by default. Optional explicit one-shot review then cancel.

    Return only after valid responses; never represent review as active blocking.
    Connection closes on all paths. No retry on an uncertain response.
    """
    if not isinstance(endpoint, ReviewEndpoint) or type(exercise_review) is not bool:
        raise AdmissionError('explicit endpoint and review choice required')
    if type(timeout) not in (int, float) or not 0 < timeout <= 1.5:
        raise AdmissionError('invalid client deadline')
    start = time.monotonic()
    with connect_review(endpoint.directory, service_uid=endpoint.service_uid,
                        client_gid=endpoint.client_gid, timeout=timeout) as sock:
        remaining = timeout - (time.monotonic() - start)
        if remaining <= 0:
            raise AdmissionError('client deadline exceeded')
        stream = _BoundedSocket(sock, remaining)
        status = _exchange(stream, {'op': 'status'}, endpoint=endpoint, state='READY_FOR_REVIEW')
        if not exercise_review:
            return ReviewResult(status.state, status.digest, status.prefix_count, status.lease_seconds)
        if check is not None:
            check(status)
        review = _exchange(stream, {'op': 'review', 'digest': endpoint.digest,
                                    'challenge': status.challenge}, endpoint=endpoint,
                           state='REVIEWED_INACTIVE', previous=status)
        cancelled = _exchange(stream, {'op': 'cancel'}, endpoint=endpoint,
                              state='CANCELLED', previous=review)
        if check is not None:
            check(cancelled)
        return cancelled


def run_review_client(endpoint, *, exercise_review=False, timeout=1.5):
    """Existing authenticated inactive inspection or one-shot review/cancel."""
    return _run_review_client(endpoint, exercise_review=exercise_review, timeout=timeout)


def run_endpoint_review_client(endpoint, plan, *, timeout=1.5):
    """Explicit Linux client-namespace coverage plus authenticated review/cancel.

    No plan is sent over IPC. The service and local plan must match the same
    independently supplied semantic digest. The local observer lives through
    cancellation. This is not a trusted service-side check, a host inventory
    attestation, a DNS/VPN completeness claim or activation authority.
    """
    import sys
    import subprocess
    from .enforcement import validate_plan
    if sys.platform != 'linux' or not isinstance(endpoint, ReviewEndpoint):
        raise AdmissionError('explicit Linux endpoint review client required')
    from .linux_endpoint_review import EndpointReview, ReviewError
    plan = validate_plan(plan)
    if not secrets.compare_digest(plan.digest, endpoint.digest):
        raise AdmissionError('local endpoint plan digest mismatch')
    try:
        with EndpointReview() as snapshot:
            def check(status=None):
                report = snapshot.review(plan)
                if report.missing:
                    raise AdmissionError(f'explicit essential coverage missing for {len(report.missing)} observed networks')
                if status is not None and (status.prefix_count, status.lease_seconds) != (plan.prefix_count, plan.lease_seconds):
                    raise AdmissionError('service metadata does not match local plan')
                return report
            check()
            result = _run_review_client(endpoint, exercise_review=True, timeout=timeout, check=check)
            # Connection has closed and cancellation was acknowledged. No
            # success report if the local snapshot was invalidated meanwhile.
            return result, check(result)
    except (ReviewError, subprocess.SubprocessError) as exc:
        raise AdmissionError('local endpoint review uncertain: ' + str(exc)) from exc
