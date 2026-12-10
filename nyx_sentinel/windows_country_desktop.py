"""One-shot Windows client and session protocol for a separate, test-app-only lab."""
from dataclasses import dataclass
import ctypes
import json
from queue import Empty, SimpleQueue
import re
import secrets
import sys
from threading import Event, Thread
from time import monotonic

from . import winpipe
from .lab_control import load_approved_plan
from .review_wire import AdmissionError, _unique_pairs, read_frame, write_frame
from .windows_country_lab import country_app_payload

MODE = 'WINDOWS_COUNTRY_APP_LAB'


def frame(stream):
    try:
        value = json.loads(read_frame(stream).decode('utf-8'), object_pairs_hook=_unique_pairs)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise AdmissionError('invalid country lab frame') from exc
    if type(value) is not dict:
        raise AdmissionError('expected country lab object')
    return value


def receipt(policy, state, challenge=None):
    return {'mode': MODE, 'state': state, 'digest': policy.digest, 'challenge': challenge,
            'prefixes': policy.prefix_count, 'lease': policy.lease_seconds, 'traffic_verified': False}


def serve_session(stream, policy, start):
    """The authenticated transport supplies identity; the client supplies no paths or policy."""
    worker = None
    challenge = secrets.token_hex(32)
    try:
        if frame(stream) != {'op': 'status'}:
            raise AdmissionError('country lab requires status first')
        write_frame(stream, receipt(policy, 'READY', challenge))
        request = frame(stream)
        if request == {'op': 'cancel'}:
            write_frame(stream, receipt(policy, 'NOT_APPLIED'))
            return
        if request != {'op': 'apply', 'digest': policy.digest, 'challenge': challenge}:
            raise AdmissionError('country plan approval mismatch')
        worker = start()  # Protected, preapproved worker selected on the server only.
        stream.deadline = monotonic() + 3
        write_frame(stream, receipt(policy, 'STARTING'))
        end = monotonic() + policy.lease_seconds + 60
        while monotonic() < end:
            stream.deadline = monotonic() + 3
            request = frame(stream)
            if request == {'op': 'cancel'}:
                worker.finish()
                stream.deadline = monotonic() + 3
                write_frame(stream, receipt(policy, 'OFF_CONFIRMED'))
                return
            if request != {'op': 'poll'}:
                raise AdmissionError('invalid country lab phase')
            if worker.finished():
                worker.finish()
                stream.deadline = monotonic() + 3
                write_frame(stream, receipt(policy, 'OFF_CONFIRMED'))
                return
            state = 'ACTIVE' if worker.committed() else 'STARTING'
            write_frame(stream, receipt(policy, state))
        raise TimeoutError('country lab session expired')
    finally:
        if worker is not None:
            worker.finish()


@dataclass(frozen=True)
class WindowsCountryApproval:
    sid: str
    digest: str
    count: int
    lease_seconds: int

    @classmethod
    def load(cls, path, digest):
        if sys.platform != 'win32' or ctypes.WinDLL('shell32').IsUserAnAdmin():
            raise AdmissionError('launch the country lab dashboard as a regular Windows user')
        sid = winpipe.account_sid(winpipe._Api().process_sid())
        plan = load_approved_plan(path, digest)
        country_app_payload(plan, digest, exact=True)
        return cls(sid, digest, plan.prefix_count, plan.lease_seconds)


class Client:
    def __init__(self, stream, approval):
        self.stream, self.approved = stream, approval

    def request(self, request, *states):
        self.stream.deadline = monotonic() + (30 if request.get('op') in ('apply', 'cancel', 'poll') else 8)
        write_frame(self.stream, request)
        row = frame(self.stream)
        state, challenge = row.get('state'), row.get('challenge')
        if state not in states:
            raise AdmissionError('unexpected country lab state')
        if state == 'READY':
            if type(challenge) is not str or not re.fullmatch('[a-f0-9]{64}', challenge):
                raise AdmissionError('invalid one-use lab challenge')
        elif challenge is not None:
            raise AdmissionError('unexpected lab challenge')
        a = self.approved
        if (row.keys() != {'mode','state','digest','challenge','prefixes','lease','traffic_verified'}
                or row['mode'] != MODE or type(row['digest']) is not str or row['digest'] != a.digest
                or type(row['prefixes']) is not int or row['prefixes'] != a.count
                or type(row['lease']) is not int or row['lease'] != a.lease_seconds
                or row['traffic_verified'] is not False):
            raise AdmissionError('country lab receipt or policy identity refused')
        return state, challenge


class WindowsDesktopTrial:
    title = 'Isolated Windows country blocking'
    description = ('Apply the approved country plan to the dedicated test executable in an isolated Windows lab. '
                   'This will not block other applications or turn country staging into an active policy.')

    def __init__(self, approval):
        self.approval = approval
        self.state = 'READY'
        self.stop_requested = Event()
        self.updates = SimpleQueue()

    @property
    def busy(self):
        return self.state in ('STARTING', 'ACTIVE', 'STOPPING')

    def apply(self):
        if self.state != 'READY':
            return False
        self.state = 'STARTING'
        Thread(target=self._run, name='sentinel-windows-country-lab', daemon=True).start()
        return True

    def stop(self):
        if self.busy:
            self.stop_requested.set()
            self.state = 'STOPPING'

    def drain(self):
        while True:
            try:
                state = self.updates.get_nowait()
            except Empty:
                return
            if state not in ('STARTING', 'ACTIVE') or not self.stop_requested.is_set():
                self.state = state

    def _run(self):
        attempted = False
        final = None
        try:
            a = self.approval
            with winpipe.connect(a.sid, country_lab=True) as stream:
                client = Client(stream, a)
                _, challenge = client.request({'op':'status'}, 'READY')
                if self.stop_requested.is_set():
                    client.request({'op':'cancel'}, 'NOT_APPLIED')
                    final = 'NOT_APPLIED'
                else:
                    attempted = True
                    client.request({'op':'apply', 'digest':a.digest, 'challenge':challenge}, 'STARTING')
                    end = monotonic() + a.lease_seconds + 65
                    while monotonic() < end:
                        if self.stop_requested.wait(0.25):
                            client.request({'op':'cancel'}, 'OFF_CONFIRMED')
                            final = 'OFF_CONFIRMED'
                            break
                        state, _ = client.request({'op':'poll'}, 'STARTING', 'ACTIVE', 'OFF_CONFIRMED')
                        if state == 'OFF_CONFIRMED':
                            final = state
                            break
                        self.updates.put(state)
        except (OSError, ValueError, RuntimeError):
            final = None
        self.updates.put(final or ('UNCONFIRMED' if attempted else 'NOT_APPLIED'))
