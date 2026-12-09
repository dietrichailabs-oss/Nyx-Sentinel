"""Authenticated, one-shot native worker admission in the existing isolated lab.

Engineering only. No desktop entry point, installed unit, elevation, host
firewall operation or production activation permission. A trusted administrator
provisions a private immutable plan and an exact unprivileged client UID.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import subprocess
import sys
import time

from native.linux.lab_trial import verify_isolation, system_binary, read_inventory
from native.linux.table_inventory import find_trial, verify_absent
from nyx_sentinel.lab_control import _unique_pairs
from nyx_sentinel.linux_network_events import NetworkChangeLatch
from nyx_sentinel.review_broker import LinuxReviewListener, _identity
from nyx_sentinel.review_service import load_service_plan, service_lock
from nyx_sentinel.service_admission import AdmissionError, MAX_MESSAGE

ROOT = Path(__file__).resolve().parents[2]
READY = re.compile(rb'TRIAL_TABLE_COMMITTED (nyx_sentinel_[a-f0-9]{16}); handle ([1-9][0-9]{0,19}); packet proof still required\n')
REMOVED = b'TRIAL_TABLE_REMOVED; verify actual connectivity separately\n'


def bounded_line(pipe, timeout=12):
    deadline = time.monotonic() + timeout
    raw = bytearray()
    while len(raw) < 4096 and not raw.endswith(b'\n'):
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([pipe], [], [], left)[0]:
            raise RuntimeError('worker readiness deadline exceeded')
        chunk = os.read(pipe.fileno(), 1)
        if not chunk:
            raise RuntimeError('worker closed before readiness')
        raw.extend(chunk)
    if not raw.endswith(b'\n'):
        raise RuntimeError('worker readiness record oversized')
    return bytes(raw)


class NativeGeneration:
    """One exact UID, one approved digest, one non-reusable native generation."""
    def __init__(self, plan, directory, client_uid, *, network_latch):
        self.plan, self.directory = plan, directory
        self.network_latch = network_latch
        self._network_reported = False
        self.client_uid = _identity(client_uid)
        if self.client_uid == 0:
            raise AdmissionError('separate unprivileged client UID required')
        self.state = 'READY_FOR_REVIEW'
        self.token = None
        self.send_terminal = False
        self.worker = None
        self.identity = None
        self.nft = system_binary('nft')

    def open(self, uid):
        if uid != self.client_uid or self.token is not None or self.state != 'READY_FOR_REVIEW':
            raise AdmissionError('unauthorized or consumed generation')
        self.send_terminal = False
        self.token = secrets.token_hex(32)
        return self.token

    def network_invalidated(self):
        event = self.network_latch.poll(0)
        if event is None:
            return False
        # Diagnostic only: do not suppress a notification or delay settlement
        # if recording fails. The directory is the protected, per-trial root.
        if not self._network_reported:
            self._network_reported = True
            try:
                fd = os.open(self.directory / 'network-invalidation.json',
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, 'w', encoding='ascii') as stream:
                    json.dump({'reason': event.reason,
                               'message_types': event.message_types}, stream)
            except OSError:
                print('AUTH_NATIVE_DIAGNOSTIC_UNAVAILABLE', file=sys.stderr, flush=True)
        return True

    def _start(self):
        if self.network_invalidated():
            raise AdmissionError('network generation invalidated before admission')
        # Original guard remains authoritative before every worker admission.
        verify_isolation()
        if read_inventory(self.nft):
            raise RuntimeError('authenticated lab requires empty initial table inventory')
        self.state = 'STARTING'
        self.worker = subprocess.Popen(
            [sys.executable, '-u', str(ROOT / 'native/linux/lab_trial.py'),
             str(self.directory / 'approved-plan.json'), '--approve-digest',
             self.plan.digest, '--isolated-lab', '--supervisor-pid', str(os.getpid())],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={'PATH': '/usr/sbin:/usr/bin', 'PYTHONPATH': str(ROOT),
                 'PYTHONDONTWRITEBYTECODE': '1', 'LC_ALL': 'C'})
        raw = bounded_line(self.worker.stdout)
        match = READY.fullmatch(raw)
        if not match or self.worker.poll() is not None:
            raise RuntimeError('unconfirmed native worker readiness')
        identity = find_trial(read_inventory(self.nft), match[1].decode('ascii'))
        if identity is None or identity.handle != int(match[2]):
            raise RuntimeError('unconfirmed native table identity')
        self.identity = identity
        self.state = 'ACTIVE_REPORTED'
        # A change during the worker transaction must settle the exact owned
        # table before an activation acknowledgement can be returned.
        if self.network_invalidated():
            self._stop()
            raise AdmissionError('network generation invalidated during activation')
        # Not a packet verdict. The supervisor independently checks the table
        # and verifies actual traffic/counters before accepting the lab.
        print(raw.decode('ascii').rstrip(), flush=True)

    def _stop(self):
        worker, self.worker = self.worker, None
        if worker is None:
            return
        if worker.poll() is None:
            worker.terminate()
        try:
            out, err = worker.communicate(timeout=15)
        except subprocess.TimeoutExpired as exc:
            worker.kill()
            worker.communicate(timeout=5)
            self.state = 'STOP_UNCONFIRMED'
            raise RuntimeError('worker cleanup timed out; timed entries remain backstop') from exc
        if (self.identity is None or worker.returncode != 0 or err or out != REMOVED
                or not verify_absent(read_inventory(self.nft), self.identity)):
            self.state = 'STOP_UNCONFIRMED'
            raise RuntimeError('worker cleanup unconfirmed; no retry')
        self.state = 'CANCELLED'
        print('AUTH_NATIVE_CLEANUP_CONFIRMED; independent traffic proof required', flush=True)

    def handle(self, token, raw):
        if token != self.token or token is None or not 0 < len(raw) <= MAX_MESSAGE:
            raise AdmissionError('inactive or malformed request')
        try:
            obj = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_pairs)
        except (ValueError, UnicodeError, RecursionError) as exc:
            raise AdmissionError('malformed native request') from exc
        if type(obj) is not dict:
            raise AdmissionError('invalid native request')
        op = obj.get('op')
        if op == 'status' and self.state == 'READY_FOR_REVIEW' and (
            set(obj) == {'op'} or (set(obj) == {'op', 'terminal'} and obj['terminal'] is True)
        ):
            self.send_terminal = obj.get('terminal') is True
        elif (op == 'activate' and set(obj) == {'op', 'digest', 'challenge'}
              and self.state == 'READY_FOR_REVIEW'):
            if (type(obj['digest']) is not str or type(obj['challenge']) is not str
                    or not secrets.compare_digest(obj['digest'], self.plan.digest)
                    or not secrets.compare_digest(obj['challenge'], token)):
                raise AdmissionError('native approval mismatch')
            self._start()
        elif op == 'cancel' and set(obj) == {'op'} and self.state == 'ACTIVE_REPORTED':
            self._stop()
        else:
            raise AdmissionError('unsupported native request or state')
        return self._response()

    def _response(self):
        return {'state': self.state, 'digest': self.plan.digest,
                'challenge': self.token if self.state == 'READY_FOR_REVIEW' else None,
                'prefix_count': self.plan.prefix_count, 'lease_seconds': self.plan.lease_seconds,
                'mode': 'ISOLATED_NATIVE_LAB', 'traffic_verified': False}

    def worker_finished(self):
        # A naturally expired or failed worker must not leave the authenticated
        # transport open with a stale ACTIVE_REPORTED state. close() still
        # demands the exact cleanup report and independent table absence.
        return self.worker is not None and self.worker.poll() is not None

    def finish(self, token):
        # Only a subscribed, authenticated client that had an active worker
        # can receive a terminal report. A failed absence check raises and no
        # response is sent. Explicit cancel has already sent its own response.
        notify = token == self.token and self.send_terminal and self.worker is not None
        self.close(token)
        if notify and self.state == 'CANCELLED':
            return self._response()
        return None

    def close(self, token):
        if token != self.token:
            return
        try:
            if self.worker is not None:
                self._stop()
        finally:
            self.token = None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--isolated-lab', action='store_true', required=True)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--approve-digest', required=True)
    parser.add_argument('--client-uid', type=int, required=True)
    parser.add_argument('--client-gid', type=int, required=True)
    args = parser.parse_args()
    verify_isolation()
    stop = False
    def request_stop(*_):
        nonlocal stop
        stop = True
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, request_stop)
    # Subscribe before loading the pinned generation. This does not claim
    # complete essential endpoint coverage or atomicity with the kernel commit.
    with NetworkChangeLatch() as latch, service_lock(args.directory, service_uid=0):
        plan = load_service_plan(args.directory, service_uid=0, digest=args.approve_digest)
        generation = NativeGeneration(plan, args.directory, args.client_uid, network_latch=latch)
        listener = LinuxReviewListener(args.directory, generation, service_uid=0,
                                       client_gid=args.client_gid)
        with listener:
            print('AUTH_NATIVE_READY', flush=True)
            deadline = time.monotonic() + 40
            while not stop and not generation.network_invalidated() and generation.state == 'READY_FOR_REVIEW':
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                try:
                    listener.serve_one(accept_timeout=min(0.25, left),
                                       session_timeout=min(30, left),
                                       active_timeout=plan.lease_seconds, finish=generation.finish,
                                       stop=lambda: stop or generation.network_invalidated() or generation.worker_finished())
                except socket.timeout:
                    pass
        if generation.state != 'CANCELLED':
            raise RuntimeError('native generation ended without confirmed cleanup')
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print('AUTH_NATIVE_STOP: ' + str(exc), file=sys.stderr, flush=True)
        raise SystemExit(2)
