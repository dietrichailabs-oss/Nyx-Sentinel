"""M0.6 local review broker. No OS firewall actions, elevation or installed daemon.

A trusted launcher provisions a protected directory and pins a plan, service UID,
client UID and client GID. One generation admits at most one reviewed policy;
connection-specific challenges prevent stale review requests from being replayed.
Linux-only transport uses actual kernel peer credentials in both directions.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import threading
import time

from .enforcement import validate_plan, MAX_LEASE
from .lab_control import _unique_pairs
from .service_admission import (AdmissionError, MAX_MESSAGE, MAX_REQUESTS_PER_SESSION,
                                linux_peer_uid, read_frame, write_frame)

_HEX = re.compile(r'[a-f0-9]{64}')


def _identity(value):
    if type(value) is not int or value < 0 or value >= 2**32 - 1:
        raise AdmissionError('explicit valid OS identity required')
    return value


def _parse(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_MESSAGE:
        raise AdmissionError('invalid request size')
    try:
        data = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_pairs)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise AdmissionError('malformed request') from exc
    if type(data) is not dict or type(data.get('op')) is not str:
        raise AdmissionError('invalid request')
    fields = {'status': {'op'}, 'review': {'op', 'digest', 'challenge'}, 'cancel': {'op'}}
    if data['op'] not in fields or set(data) != fields[data['op']]:
        raise AdmissionError('unsupported operation or fields')
    if data['op'] == 'review':
        for key in ('digest', 'challenge'):
            if type(data[key]) is not str or not _HEX.fullmatch(data[key]):
                raise AdmissionError('invalid digest or challenge')
    return data


class ReviewGeneration:
    """One immutable reviewed policy, one active connection, no activation API."""
    def __init__(self, plan, *, client_uid, clock=time.monotonic):
        self._plan = validate_plan(plan)
        self._digest = self._plan.digest
        self._client_uid = _identity(client_uid)
        self._clock = clock
        self._lock = threading.Lock()
        self._state = 'READY_FOR_REVIEW'
        self._active = None
        self._deadline = None
        self._requests = 0

    @property
    def plan(self):
        return self._plan

    @property
    def digest(self):
        return self._digest

    @property
    def client_uid(self):
        return self._client_uid

    def open(self, uid):
        if _identity(uid) != self.client_uid:
            raise AdmissionError('unauthorized peer')
        with self._lock:
            if self._active is not None:
                raise AdmissionError('another connection is active')
            self._active = secrets.token_hex(32)
            self._requests = 0
            return self._active

    def _expire(self):
        if self._state == 'REVIEWED_INACTIVE' and self._clock() >= self._deadline:
            self._state = 'EXPIRED'
            self._deadline = None

    def handle(self, token, raw):
        with self._lock:
            if self._active is None or token != self._active:
                raise AdmissionError('inactive connection')
            self._expire()
            self._requests += 1
            if self._requests > MAX_REQUESTS_PER_SESSION:
                self._state = 'CANCELLED'
                self._deadline = None
                raise AdmissionError('request budget exhausted')
            req = _parse(raw)
            if req['op'] == 'review':
                if self._state != 'READY_FOR_REVIEW':
                    raise AdmissionError('generation consumed')
                if not secrets.compare_digest(req['challenge'], token):
                    raise AdmissionError('stale connection challenge')
                if not secrets.compare_digest(req['digest'], self.digest):
                    raise AdmissionError('reviewed digest mismatch')
                self._state = 'REVIEWED_INACTIVE'
                self._deadline = self._clock() + self.plan.lease_seconds
            elif req['op'] == 'cancel':
                self._state = 'CANCELLED'
                self._deadline = None
            return {'state': self._state, 'digest': self.digest,
                    'challenge': token if self._state == 'READY_FOR_REVIEW' else None,
                    'prefix_count': self.plan.prefix_count, 'lease_seconds': self.plan.lease_seconds,
                    'mode': 'OFFLINE_REVIEW_ONLY', 'firewall_active': False, 'traffic_verified': False}

    def close(self, token):
        with self._lock:
            if self._active is None or token != self._active:
                return
            self._expire()
            if self._state == 'REVIEWED_INACTIVE':
                self._state = 'CANCELLED'
                self._deadline = None
            self._active = None

    @property
    def state(self):
        with self._lock:
            self._expire()
            return self._state


def _protected_directory(directory, service_uid):
    """Refuse symlinked or writable ancestors. Administrator provisions the path.

    Trusted root/service owners are the only actors allowed to replace ancestors.
    No path creation, permission changes or fallback into shared temp directories.
    """
    path = Path(directory)
    if not path.is_absolute() or '..' in path.parts or path == Path('/'):
        raise AdmissionError('protected absolute service directory required')
    for part in reversed((path, *path.parents)):
        info = part.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, service_uid)
                or stat.S_IMODE(info.st_mode) & 0o022):
            raise AdmissionError('unsafe directory ancestry')
    info = path.lstat()
    if info.st_uid != service_uid or stat.S_IMODE(info.st_mode) not in (0o700, 0o750):
        raise AdmissionError('service directory must be owned by service UID and mode 0700/0750')
    return path


def _socket_identity(path, service_uid, client_gid):
    info = path.lstat()
    if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != service_uid
            or info.st_gid != client_gid or stat.S_IMODE(info.st_mode) != 0o660):
        raise AdmissionError('unsafe service socket identity')
    return (info.st_dev, info.st_ino)


class _BoundedSocket:
    def __init__(self, conn, timeout, stop=None):
        self.conn = conn
        self.deadline = time.monotonic() + timeout
        self.stop = stop

    def check_stop(self):
        if self.stop is not None and self.stop():
            raise AdmissionError('service shutdown requested')

    def _remaining(self, *, interruptible=False):
        self.check_stop()
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError('connection deadline exceeded')
        self.conn.settimeout(min(left, 0.2) if interruptible and self.stop is not None else left)

    def recv(self, n):
        # Poll only the individual recv, not the framed request: partial
        # reads are preserved by read_frame and never retried as a new frame.
        while True:
            self._remaining(interruptible=True)
            try:
                return self.conn.recv(n)
            except socket.timeout:
                if self.stop is None:
                    raise

    def sendall(self, raw):
        self._remaining()
        self.conn.sendall(raw)


class LinuxReviewListener:
    """Explicitly opened, bounded review-only listener; no background service.

    The trusted launcher must already be running as service_uid. The only
    accepted socket name is review.sock inside its administrator-owned directory.
    """
    def __init__(self, directory, generation, *, service_uid, client_gid):
        if not hasattr(socket, 'SO_PEERCRED'):
            raise AdmissionError('Linux peer credentials unavailable')
        self.uid, self.gid = _identity(service_uid), _identity(client_gid)
        if os.geteuid() != self.uid:
            raise AdmissionError('launcher service UID mismatch')
        self.directory = _protected_directory(directory, self.uid)
        directory_info = self.directory.lstat()
        if generation.client_uid != self.uid and (directory_info.st_gid != self.gid or
                                                   stat.S_IMODE(directory_info.st_mode) != 0o750):
            raise AdmissionError('cross-UID directory must have approved group and mode 0750')
        self.path = self.directory / 'review.sock'
        self.generation = generation
        self._listener = None
        self._inode = None

    def __enter__(self):
        if self._listener is not None:
            raise AdmissionError('listener already open')
        # Do not remove a pre-existing socket or any other object.
        try:
            self.path.lstat()
        except FileNotFoundError:
            pass
        else:
            raise AdmissionError('service socket path already exists')
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.bind(str(self.path))
            info = self.path.lstat()
            self._inode = (info.st_dev, info.st_ino)
            os.chown(self.path, self.uid, self.gid)
            os.chmod(self.path, 0o660)
            if _socket_identity(self.path, self.uid, self.gid) != self._inode:
                raise AdmissionError('socket identity changed')
            sock.listen(1)
            self._listener = sock
            return self
        except BaseException:
            sock.close()
            self._cleanup()
            raise

    def _cleanup(self):
        if self._inode is not None:
            try:
                info = self.path.lstat()
                if stat.S_ISSOCK(info.st_mode) and (info.st_dev, info.st_ino) == self._inode:
                    self.path.unlink()
            except FileNotFoundError:
                pass
            finally:
                self._inode = None

    def __exit__(self, *_):
        if self._listener is not None:
            self._listener.close()
            self._listener = None
        self._cleanup()

    def serve_one(self, *, accept_timeout=2.0, session_timeout=2.0, stop=None,
                  active_timeout=None, finish=None):
        if self._listener is None:
            raise AdmissionError('listener not open')
        if not 0 < accept_timeout <= 30 or not 0 < session_timeout <= 30:
            raise AdmissionError('invalid listener timeout')
        # Review-only callers keep the original admission/session ceiling.
        # Only the trusted native launcher may supply a bounded post-activation
        # budget, derived from its administrator-pinned plan, never the peer.
        if active_timeout is not None and (type(active_timeout) is not int or
                                           not 0 < active_timeout <= MAX_LEASE):
            raise AdmissionError('invalid native active timeout')
        if finish is not None and active_timeout is None:
            raise AdmissionError('terminal delivery requires a native session')
        self._listener.settimeout(accept_timeout)
        conn, _ = self._listener.accept()
        token = None
        with conn:
            try:
                token = self.generation.open(linux_peer_uid(conn))
                bounded = _BoundedSocket(conn, session_timeout, stop=stop)
                for _ in range(MAX_REQUESTS_PER_SESSION):
                    request = read_frame(bounded)
                    bounded.check_stop()
                    response = self.generation.handle(token, request)
                    write_frame(bounded, response)
                    if active_timeout is not None and response['state'] == 'ACTIVE_REPORTED':
                        # One transition only, after the response met the
                        # original admission deadline. The worker's separate
                        # lease and stop callback remain authoritative.
                        bounded.deadline = time.monotonic() + active_timeout
                        active_timeout = None
                    if response['state'] in ('CANCELLED', 'EXPIRED'):
                        break
            except (OSError, AdmissionError):
                pass  # no metadata to unauthorized/malformed peers
            finally:
                if token is not None:
                    if finish is None:
                        self.generation.close(token)
                    else:
                        terminal = finish(token)
                        if terminal is not None:
                            try:
                                write_frame(_BoundedSocket(conn, 1.0), terminal)
                            except OSError:
                                pass  # client may already have disconnected


def connect_review(directory, *, service_uid, client_gid, timeout=2.0):
    """Authenticate service UID from the kernel, not the socket's claimed data."""
    uid, gid = _identity(service_uid), _identity(client_gid)
    if not hasattr(socket, 'SO_PEERCRED') or not 0 < timeout <= 30:
        raise AdmissionError('unsupported transport or timeout')
    path = _protected_directory(directory, uid) / 'review.sock'
    before = _socket_identity(path, uid, gid)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect(str(path))
        if linux_peer_uid(sock) != uid or _socket_identity(path, uid, gid) != before:
            raise AdmissionError('server identity mismatch')
        return sock
    except BaseException:
        sock.close()
        raise
