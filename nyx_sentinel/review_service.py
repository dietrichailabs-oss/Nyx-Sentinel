"""Bounded Linux review-only process; no firewall API, elevation or installation.

Run only from a trusted launcher with an explicitly approved policy digest.
The caller provisions a protected directory and a private approved-plan.json.
No daemon auto-start or automatic recovery of unknown filesystem objects.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import errno
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import stat
import threading
import time

from .lab_control import MAX_PLAN_BYTES, decode_plan
from .review_broker import (LinuxReviewListener, ReviewGeneration, _identity,
                            _protected_directory, _socket_identity)
from .service_admission import AdmissionError


def _linux_required():
    if not hasattr(socket, 'SO_PEERCRED') or not hasattr(os, 'O_NOFOLLOW'):
        raise AdmissionError('Linux protected review service required')


def _private_regular(fd, uid, modes):
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) not in modes):
        raise AdmissionError('private single-link service file required')
    return info


def load_service_plan(directory, *, service_uid, digest):
    """Read the fixed administrator-owned file once, never follow links/FIFOs."""
    _linux_required()
    uid = _identity(service_uid)
    directory = _protected_directory(directory, uid)
    if type(digest) is not str or re.fullmatch(r'[a-f0-9]{64}', digest) is None:
        raise AdmissionError('explicit approved policy digest required')
    fd = os.open(directory / 'approved-plan.json',
                 os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        _private_regular(fd, uid, (0o400, 0o600))
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            raw = stream.read(MAX_PLAN_BYTES + 1)
        plan = decode_plan(raw)
        if not secrets.compare_digest(plan.digest, digest):
            raise AdmissionError('approved digest mismatch')
        return plan
    finally:
        os.close(fd)


@contextmanager
def service_lock(directory, *, service_uid):
    """Persistent private lock inode; a process crash releases the kernel lock.

    Never remove the lock file: deleting it could permit two generations to lock
    different inodes. Directory ownership protects this cooperative protocol.
    """
    _linux_required()
    import fcntl
    uid = _identity(service_uid)
    if os.geteuid() != uid:
        raise AdmissionError('service identity mismatch')
    directory = _protected_directory(directory, uid)
    path = directory / 'review.lock'
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    try:
        info = _private_regular(fd, uid, (0o600,))
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise AdmissionError('another review service owns the lock') from exc
        current = path.lstat()
        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            raise AdmissionError('service lock identity changed')
        yield
    finally:
        os.close(fd)


def _assert_no_kernel_endpoint(path):
    # A bound-but-not-yet-listening socket also returns ECONNREFUSED. Refuse
    # such a known endpoint in this Linux network namespace rather than unlinking
    # it. This is an additional conservative check, not a global namespace scan.
    name = os.fsencode(path)
    if b'\n' in name or b'\r' in name:
        raise AdmissionError('ambiguous socket pathname; retained')
    with open('/proc/net/unix', 'rb') as table:
        header = table.readline()
        if not header.startswith(b'Num'):
            raise AdmissionError('kernel socket inventory unavailable; retained')
        for line in table:
            columns = line.rstrip(b'\n').split(maxsplit=7)
            if len(columns) == 8 and columns[7] == name:
                raise AdmissionError('kernel endpoint still exists; retained')


def _recover_stale_socket(directory, *, service_uid, client_gid):
    """Caller holds service_lock and explicitly requested stale recovery.

    Require exact socket ownership/mode and kernel ECONNREFUSED. Any live,
    replaced, ambiguous or foreign endpoint is retained. No firewall recovery
    is implied. This is only for this service in its expected namespace; trust
    assumes the administrator/service UID is not hostile.
    """
    path = directory / 'review.sock'
    try:
        before = _socket_identity(path, service_uid, client_gid)
    except FileNotFoundError:
        return False
    _assert_no_kernel_endpoint(path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        probe.settimeout(0.25)
        try:
            result = probe.connect_ex(str(path))
        except OSError as exc:
            raise AdmissionError('socket liveness uncertain; retained') from exc
    if result != errno.ECONNREFUSED:
        raise AdmissionError('socket not confirmed stale; retained')
    _assert_no_kernel_endpoint(path)
    if _socket_identity(path, service_uid, client_gid) != before:
        raise AdmissionError('socket identity changed; retained')
    path.unlink()
    return True


def run_review_service(directory, *, service_uid, client_uid, client_gid, digest,
                       lifetime=60.0, recover_stale=False, stop=None, report=print):
    """One explicitly admitted generation, bounded idle/session time, no activation.

    Must be invoked from the trusted launcher. The stop event may be set by a
    signal handler. No new client is admitted after the terminal generation.
    Socket reads have a <=2-second absolute session deadline; an in-flight
    session may finish after a stop request, but cannot perform firewall actions.
    """
    _linux_required()
    uid, client, gid = map(_identity, (service_uid, client_uid, client_gid))
    if os.geteuid() != uid:
        raise AdmissionError('service identity mismatch')
    if type(lifetime) not in (int, float) or not 0 < lifetime <= 300:
        raise AdmissionError('service lifetime must be >0 and <=300 seconds')
    if type(recover_stale) is not bool:
        raise AdmissionError('explicit stale-recovery choice required')
    stop = stop if stop is not None else threading.Event()
    directory = _protected_directory(directory, uid)
    with service_lock(directory, service_uid=uid):
        plan = load_service_plan(directory, service_uid=uid, digest=digest)
        generation = ReviewGeneration(plan, client_uid=client)
        # Validate directory/group identity before allowing recovery.
        listener = LinuxReviewListener(directory, generation, service_uid=uid, client_gid=gid)
        if stop.is_set():
            return 'STOPPED_BEFORE_LISTEN'
        if recover_stale and _recover_stale_socket(directory, service_uid=uid, client_gid=gid):
            report('STALE_REVIEW_SOCKET_REMOVED')
        deadline = time.monotonic() + lifetime
        with listener:
            report('REVIEW_SERVICE_READY_INACTIVE')
            while not stop.is_set() and generation.state == 'READY_FOR_REVIEW':
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                try:
                    listener.serve_one(accept_timeout=min(0.25, remaining),
                                       session_timeout=min(2.0, remaining))
                except socket.timeout:
                    pass
            state = generation.state
        # This reports IPC cleanup only, never native enforcement or rollback.
        if stop.is_set():
            return 'STOPPED'
        return state if state != 'READY_FOR_REVIEW' else 'SERVICE_DEADLINE'


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--service-uid', type=int, required=True)
    parser.add_argument('--client-uid', type=int, required=True)
    parser.add_argument('--client-gid', type=int, required=True)
    parser.add_argument('--approve-digest', required=True)
    parser.add_argument('--lifetime', type=float, default=60.0)
    parser.add_argument('--recover-stale-socket', action='store_true')
    args = parser.parse_args(argv)
    stop = threading.Event()
    previous = {}
    try:
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous[sig] = signal.signal(sig, lambda *_: stop.set())
        state = run_review_service(args.directory, service_uid=args.service_uid,
                                   client_uid=args.client_uid, client_gid=args.client_gid,
                                   digest=args.approve_digest, lifetime=args.lifetime,
                                   recover_stale=args.recover_stale_socket, stop=stop,
                                   report=lambda line: print(line, flush=True))
        print(f'REVIEW_SERVICE_CLOSED {state}; no firewall actions', flush=True)
        return 0
    except (OSError, ValueError) as exc:
        print(f'REVIEW_SERVICE_REFUSED: {exc}', flush=True)
        return 2
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


if __name__ == '__main__':
    raise SystemExit(main())
