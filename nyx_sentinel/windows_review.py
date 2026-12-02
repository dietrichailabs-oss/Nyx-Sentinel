"""One-shot Windows review trial, no native firewall activation or service install."""
from __future__ import annotations
import argparse
from dataclasses import asdict
import json
from pathlib import Path
import re
import sys
import struct
from threading import Event
from . import winpipe
from .lab_control import load_approved_plan
from .review_broker import ReviewGeneration
from .review_client import ReviewResult, parse_response
from .service_admission import (AdmissionError, MAX_MESSAGE, MAX_REQUESTS_PER_SESSION,
                                _read_exact, read_frame, write_frame, parse_request)


def _digest(value):
    if type(value) is not str or not re.fullmatch('[a-f0-9]{64}', value):
        raise AdmissionError('explicit approved policy SHA-256 required')
    return value


def _serve_authenticated(stream, generation, *, status_only=False):
    if type(status_only) is not bool:
        raise AdmissionError('explicit Windows server mode required')
    # The Windows stream authenticates the SID on EACH successful read. The
    # constant UID is an internal adapter slot, never an OS credential claim.
    token = None
    try:
        for _ in range(MAX_REQUESTS_PER_SESSION):
            first = stream.recv(1)
            if not first:
                if status_only:
                    raise AdmissionError('status-only endpoint requires one complete request')
                break  # orderly EOF between frames
            length, = struct.unpack('!I', first + _read_exact(stream, 3))
            if not 0 < length <= MAX_MESSAGE:
                raise AdmissionError('invalid frame length')
            raw = _read_exact(stream, length)
            if status_only and parse_request(raw) != {'op': 'status'}:
                raise AdmissionError('status-only endpoint refuses non-status operation')
            if token is None:
                token = generation.open(0)
            response = generation.handle(token, raw)
            write_frame(stream, response)
            if status_only or response['state'] in ('CANCELLED', 'EXPIRED'):
                # Avoid unbounded FlushFileBuffers and leave the reply readable
                # until the client disconnects, sends unexpected data or times out.
                if stream.recv(1):
                    raise AdmissionError('unexpected bytes after terminal response')
                break
    finally:
        if token is not None:
            generation.close(token)


def serve_once(plan, *, client_sid, accept_timeout=15, session_timeout=2, status_only=False, stop_event=None):
    if type(status_only) is not bool:
        raise AdmissionError('explicit Windows server mode required')
    if accept_timeout is None and (not status_only or not isinstance(stop_event, Event)):
        raise AdmissionError('indefinite idle requires stoppable status-only mode')
    sid = winpipe.account_sid(client_sid)
    generation = ReviewGeneration(plan, client_uid=0)
    with winpipe.listen(sid, accept_timeout=accept_timeout, session_timeout=session_timeout, stop_event=stop_event) as stream:
        _serve_authenticated(stream, generation, status_only=status_only)
    return generation.state


def serve_status_sessions(plan, *, client_sid, max_sessions, stop_event,
                          accept_timeout=15, session_timeout=2):
    """Bounded, review-only service-host building block; no installation or activation.

    Each completed exchange closes its pipe and starts a fresh generation.
    A stop during accept or I/O is distinct from a completed exchange.
    Unexpected authentication, framing and timeout failures propagate; do not
    reopen automatically following a refused session.
    """
    if type(max_sessions) is not int or not 1 <= max_sessions <= 16:
        raise AdmissionError('explicit bounded status session count required')
    if not isinstance(stop_event, Event):
        raise AdmissionError('explicit status service stop event required')
    sid = winpipe.account_sid(client_sid)
    completed = 0
    while completed < max_sessions:
        if stop_event.is_set():
            return completed, 'STOPPED'
        try:
            state = serve_once(plan, client_sid=sid, accept_timeout=accept_timeout,
                               session_timeout=session_timeout, status_only=True,
                               stop_event=stop_event)
        except winpipe.PipeStopped:
            if not stop_event.is_set():
                raise
            return completed, 'STOPPED'
        if state != 'READY_FOR_REVIEW':
            raise AdmissionError('unexpected status service state')
        completed += 1
    return completed, 'LIMIT_REACHED'


def serve_status_service(plan, *, client_sid, stop_event, session_timeout=2):
    """Idle until explicit SCM STOP; each authenticated exchange stays bounded.

    No automatic retry of refused or timed-out client sessions. A fresh
    review generation is created only after a fully completed exchange.
    No policy mutation, activation or service installation.
    """
    if not isinstance(stop_event, Event):
        raise AdmissionError('explicit status service stop event required')
    sid = winpipe.account_sid(client_sid)
    winpipe._deadline(session_timeout)
    while not stop_event.is_set():
        try:
            state = serve_once(plan, client_sid=sid, accept_timeout=None,
                               session_timeout=session_timeout, status_only=True,
                               stop_event=stop_event)
        except winpipe.PipeStopped:
            if not stop_event.is_set():
                raise
            break
        if state != 'READY_FOR_REVIEW':
            raise AdmissionError('unexpected status service state')
    return 'STOPPED'


def _client_exchange(stream, digest, exercise_review):
    def request(obj, state, previous=None):
        write_frame(stream, obj)
        return parse_response(read_frame(stream), digest=digest, expected_state=state, previous=previous)
    status = request({'op':'status'}, 'READY_FOR_REVIEW')
    if not exercise_review:
        return ReviewResult(status.state, status.digest, status.prefix_count, status.lease_seconds)
    review = request({'op':'review', 'digest':digest, 'challenge':status.challenge}, 'REVIEWED_INACTIVE', status)
    return request({'op':'cancel'}, 'CANCELLED', review)


def inspect(*, client_sid, digest, exercise_review=False, timeout=1.5):
    sid = winpipe.account_sid(client_sid)
    _digest(digest)
    if type(exercise_review) is not bool:
        raise AdmissionError('explicit review choice required')
    with winpipe.connect(sid, timeout=timeout) as stream:
        return _client_exchange(stream, digest, exercise_review)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command', required=True)
    server = sub.add_parser('serve-once')
    status_server = sub.add_parser('serve-status-once', help='one authenticated status request; no review or cancel')
    client = sub.add_parser('inspect')
    for cmd in (server, status_server, client):
        cmd.add_argument('--client-sid', required=True)
        cmd.add_argument('--digest', required=True)
    for cmd in (server, status_server):
        cmd.add_argument('--plan', required=True, type=Path)
    client.add_argument('--exercise-review', action='store_true')
    a = p.parse_args(argv)
    try:
        _digest(a.digest)
        winpipe.account_sid(a.client_sid)
        if sys.platform != 'win32':
            raise AdmissionError('native Windows host required')
        if a.command in ('serve-once', 'serve-status-once'):
            # Administrator-provisioned file and independently approved digest.
            # No client-supplied path. Review only; production file ACL checks pending.
            plan = load_approved_plan(a.plan, a.digest)
            result = {'state': serve_once(plan, client_sid=a.client_sid,
                                          status_only=a.command == 'serve-status-once'),
                      'mode':'OFFLINE_REVIEW_ONLY', 'firewall_active':False}
        else:
            result = asdict(inspect(client_sid=a.client_sid, digest=a.digest, exercise_review=a.exercise_review))
        print(json.dumps(result))
        return 0
    except (OSError, ValueError) as exc:
        # Status-only receipts are safe to retain; do not emit paths or native details.
        detail = type(exc).__name__ if a.command == 'serve-status-once' else str(exc)
        print(f'Windows review STOP: {detail}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
