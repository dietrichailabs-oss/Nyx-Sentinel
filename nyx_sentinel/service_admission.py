"""M0.5 offline service-admission prototype. No firewall or elevation operations.

A trusted lab administrator supplies an immutable reviewed plan and one local
UID. Linux transport binds requests to kernel-provided peer credentials. No
client-provided path, UID, plan, command line, or executable is accepted.
Not an installed daemon or a production privilege boundary.
"""
from __future__ import annotations
import json
import re
import secrets
import socket
import struct
import threading
import time
from .enforcement import validate_plan
from .lab_control import _unique_pairs

MAX_MESSAGE = 4096
MAX_REQUESTS_PER_SESSION = 16


class AdmissionError(ValueError):
    pass


def parse_request(raw: bytes) -> dict:
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_MESSAGE:
        raise AdmissionError('invalid message length')
    try:
        req = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_pairs)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise AdmissionError('malformed request') from exc
    if type(req) is not dict or type(req.get('op')) is not str:
        raise AdmissionError('invalid request')
    fields = {'status': {'op'}, 'review': {'op', 'digest'}, 'cancel': {'op'}}
    if req.get('op') not in fields or set(req) != fields[req['op']]:
        raise AdmissionError('unsupported operation or fields')
    if req['op'] == 'review' and (type(req['digest']) is not str or
                                 re.fullmatch('[a-f0-9]{64}', req['digest']) is None):
        raise AdmissionError('invalid digest')
    return req


class ReviewSession:
    """One-shot, connection-scoped review. Cannot activate the firewall.

    The administrator pins the plan before constructing the session. No new
    policy can be submitted by a client. Approval expires and cannot be renewed
    or reused. On disconnect the review is cleared. A separate, future native
    service must bind any activation to the same reviewed policy and identity.
    """
    def __init__(self, plan, *, authorized_uid: int, clock=time.monotonic):
        if type(authorized_uid) is not int or authorized_uid < 0:
            raise AdmissionError('explicit valid UID required')
        self._plan = validate_plan(plan)
        self._digest = self._plan.digest
        self._uid = authorized_uid
        self._clock = clock
        self._lock = threading.Lock()
        self._state = 'READY_FOR_REVIEW'
        self._deadline = None
        self._requests = 0

    def _expire(self):
        if self._state == 'REVIEWED_INACTIVE' and self._clock() >= self._deadline:
            self._state = 'EXPIRED'
            self._deadline = None

    def _snapshot(self):
        return {'state': self._state, 'digest': self._digest,
                'prefix_count': self._plan.prefix_count,
                'lease_seconds': self._plan.lease_seconds,
                'firewall_active': False, 'traffic_verified': False,
                'mode': 'OFFLINE_REVIEW_ONLY'}

    def handle(self, raw: bytes, *, peer_uid: int):
        if type(peer_uid) is not int or peer_uid != self._uid:
            raise AdmissionError('unauthorized local identity')
        with self._lock:
            self._expire()
            self._requests += 1
            if self._requests > MAX_REQUESTS_PER_SESSION:
                self._state = 'CANCELLED'
                self._deadline = None
                raise AdmissionError('request budget exhausted')
            req = parse_request(raw)
            if req['op'] == 'review':
                if self._state != 'READY_FOR_REVIEW':
                    raise AdmissionError('review already consumed or cancelled')
                if not secrets.compare_digest(req['digest'], self._digest):
                    raise AdmissionError('reviewed digest mismatch')
                self._deadline = self._clock() + self._plan.lease_seconds
                self._state = 'REVIEWED_INACTIVE'
            elif req['op'] == 'cancel':
                self._state = 'CANCELLED'
                self._deadline = None
            return self._snapshot()

    def disconnect(self):
        with self._lock:
            self._state = 'CANCELLED'
            self._deadline = None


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


def linux_peer_uid(sock):
    # No fallback to process UID or client-supplied identity.
    if not hasattr(socket, 'SO_PEERCRED') or sock.family != socket.AF_UNIX:
        raise AdmissionError('kernel peer credentials unavailable')
    size = struct.calcsize('iII')
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, size)
    pid, uid, _gid = struct.unpack('iII', raw)
    if pid <= 0:
        raise AdmissionError('invalid peer credentials')
    return uid


def serve_review_connection(sock, session: ReviewSession, *, timeout=2.0):
    """Handle an already-connected AF_UNIX stream; owns and closes it.

    No socket pathname/listener, root service, or native backend is created.
    An absolute session deadline prevents a slow peer from holding the
    connection indefinitely. Each read/write uses the remaining wall budget.
    """
    deadline = time.monotonic() + timeout
    class BoundedSocket:
        def recv(self, n):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('session expired')
            sock.settimeout(remaining)
            return sock.recv(n)
        def sendall(self, raw):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('session expired')
            sock.settimeout(remaining)
            sock.sendall(raw)
    bounded = BoundedSocket()
    try:
        uid = linux_peer_uid(sock)
        for _ in range(MAX_REQUESTS_PER_SESSION):
            raw = read_frame(bounded)
            response = session.handle(raw, peer_uid=uid)
            write_frame(bounded, response)
            if response['state'] in ('CANCELLED', 'EXPIRED'):
                break
    except (OSError, AdmissionError):
        # Close silently on malformed or unauthorized input; no policy metadata.
        pass
    finally:
        session.disconnect()
        sock.close()
