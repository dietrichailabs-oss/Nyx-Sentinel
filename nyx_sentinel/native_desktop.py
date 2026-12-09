"""One-shot unprivileged desktop controls for the separately guarded Linux lab."""
from dataclasses import dataclass
import os
from pathlib import Path
from queue import SimpleQueue
import sys
from threading import Event, Thread
from time import monotonic

from .lab_control import load_approved_plan
from .native_lab_client import NativeLabSession
from .review_client import ReviewEndpoint


@dataclass(frozen=True)
class NativeDesktopApproval:
    endpoint: ReviewEndpoint
    count: int
    lease_seconds: int

    @classmethod
    def load(cls, *, directory, client_gid, digest, plan_path: Path):
        if sys.platform != 'linux' or os.geteuid() in (0, 0xffffffff):
            raise ValueError('The native lab desktop must run as an unprivileged Linux user.')
        endpoint = ReviewEndpoint(directory, 0, client_gid, digest)
        plan = load_approved_plan(plan_path, digest)
        return cls(endpoint, plan.prefix_count, plan.lease_seconds)


class DesktopTrial:
    """UI-thread lifecycle state, one worker which exclusively owns the channel."""

    def __init__(self, approval):
        self.approval = approval
        self.state = 'READY'
        self.stop_requested = Event()
        self._updates = SimpleQueue()

    @property
    def busy(self):
        return self.state in ('STARTING', 'ACTIVE', 'STOPPING')

    def apply(self):
        if self.state != 'READY':
            return False
        self.state = 'STARTING'
        Thread(target=self._run, name='sentinel-native-desktop', daemon=True).start()
        return True

    def stop(self):
        if self.busy:
            self.stop_requested.set()
            self.state = 'STOPPING'

    def drain(self):
        while not self._updates.empty():
            state = self._updates.get_nowait()
            if state != 'ACTIVE' or not self.stop_requested.is_set():
                self.state = state
        return self.state

    def _run(self):
        approved = self.approval
        attempted = False
        try:
            with NativeLabSession(approved.endpoint, prefix_count=approved.count,
                                  lease_seconds=approved.lease_seconds, terminal=True) as session:
                if self.stop_requested.is_set():
                    self._updates.put('NOT_APPLIED')
                    return
                attempted = True
                session.activate()
                self._updates.put('ACTIVE')
                deadline = monotonic() + approved.lease_seconds + 20
                while monotonic() < deadline:
                    if session.poll_terminal():
                        self._updates.put('OFF_CONFIRMED')
                        return
                    if self.stop_requested.is_set():
                        session.cancel()
                        self._updates.put('OFF_CONFIRMED')
                        return
        except Exception:
            pass  # No trust in incomplete/malformed receipts, no retry.
        self._updates.put('UNCONFIRMED' if attempted else 'NOT_APPLIED')
