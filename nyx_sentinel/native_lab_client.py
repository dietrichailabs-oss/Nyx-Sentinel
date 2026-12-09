"""Authenticated client session for the explicitly isolated native service.

The caller must independently approve
the exact digest, count and lease. A service report is not a packet verdict.
Closing the connection triggers server-side settlement; it is not proof of
cleanup. No reconnect, automatic activation, or retry on uncertain results.
"""
from __future__ import annotations
import json
import secrets
import select
from .enforcement import MAX_PREFIXES, MIN_LEASE, MAX_LEASE
from .lab_control import _unique_pairs
from .review_broker import connect_review, _BoundedSocket
from .review_client import ReviewEndpoint, _HEX
from .service_admission import AdmissionError, read_frame, write_frame


class NativeLabSession:
    def __init__(self, endpoint, *, prefix_count, lease_seconds, terminal=False):
        if not isinstance(endpoint, ReviewEndpoint):
            raise AdmissionError('explicit authenticated endpoint required')
        if type(prefix_count) is not int or not 0 <= prefix_count <= MAX_PREFIXES:
            raise AdmissionError('invalid approved prefix count')
        if type(lease_seconds) is not int or not MIN_LEASE <= lease_seconds <= MAX_LEASE:
            raise AdmissionError('invalid approved lease')
        if type(terminal) is not bool:
            raise AdmissionError('invalid terminal subscription')
        self.terminal = terminal
        self.endpoint = endpoint
        self.count, self.lease = prefix_count, lease_seconds
        self.state = 'NEW'
        self._sock = None
        self._challenge = None

    def _exchange(self, request, state):
        stream = _BoundedSocket(self._sock, 20)
        write_frame(stream, request)
        self._receive(stream, state)

    def _receive(self, stream, state):
        try:
            obj = json.loads(read_frame(stream).decode('utf-8'), object_pairs_hook=_unique_pairs)
        except (ValueError, UnicodeError, RecursionError) as exc:
            raise AdmissionError('malformed native response') from exc
        fields = {'state', 'digest', 'challenge', 'prefix_count', 'lease_seconds', 'mode', 'traffic_verified'}
        if type(obj) is not dict or set(obj) != fields:
            raise AdmissionError('unexpected native response fields')
        if (obj['state'] != state or obj['mode'] != 'ISOLATED_NATIVE_LAB'
                or obj['traffic_verified'] is not False
                or type(obj['digest']) is not str
                or not secrets.compare_digest(obj['digest'], self.endpoint.digest)
                or type(obj['prefix_count']) is not int or obj['prefix_count'] != self.count
                or type(obj['lease_seconds']) is not int or obj['lease_seconds'] != self.lease):
            raise AdmissionError('unexpected native response or policy metadata')
        challenge = obj['challenge']
        if state == 'READY_FOR_REVIEW':
            if type(challenge) is not str or not _HEX.fullmatch(challenge):
                raise AdmissionError('invalid native challenge')
        elif challenge is not None:
            raise AdmissionError('consumed native challenge returned')
        self.state = state
        self._challenge = challenge

    def __enter__(self):
        if self.state != 'NEW':
            raise AdmissionError('native session cannot be reused')
        self.state = 'UNCONFIRMED'
        try:
            self._sock = connect_review(self.endpoint.directory, service_uid=self.endpoint.service_uid,
                                        client_gid=self.endpoint.client_gid, timeout=1.5)
            req = {'op': 'status', 'terminal': True} if self.terminal else {'op': 'status'}
            self._exchange(req, 'READY_FOR_REVIEW')
            return self
        except BaseException:
            self.close()
            raise

    def activate(self):
        if self.state != 'READY_FOR_REVIEW':
            raise AdmissionError('native session is not ready')
        challenge, self._challenge = self._challenge, None
        self.state = 'UNCONFIRMED'
        try:
            self._exchange({'op': 'activate', 'digest': self.endpoint.digest,
                            'challenge': challenge}, 'ACTIVE_REPORTED')
        except BaseException:
            self.close()
            raise

    def poll_terminal(self, seconds=0.2):
        """Read a requested terminal report only when the authenticated socket is readable."""
        if not self.terminal or self.state != 'ACTIVE_REPORTED' or not 0 <= seconds <= 0.5:
            raise AdmissionError('terminal polling unavailable')
        if not select.select([self._sock], [], [], seconds)[0]:
            return False
        self._receive(_BoundedSocket(self._sock, 1.5), 'CANCELLED')
        return True

    def cancel(self):
        if self.state != 'ACTIVE_REPORTED':
            raise AdmissionError('native session is not active-reported')
        self.state = 'UNCONFIRMED'
        try:
            self._exchange({'op': 'cancel'}, 'CANCELLED')
        except BaseException:
            self.close()
            raise

    def close(self):
        if self._sock is not None:
            self._sock.close()
            self._sock = None
        self._challenge = None
        if self.state != 'CANCELLED':
            self.state = 'CLOSED_UNCONFIRMED'

    def __exit__(self, *_):
        self.close()
