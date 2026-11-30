"""Engineering-only lifecycle simulation, deliberately disconnected from IPC/UI.

Models the next native adapter contract with in-memory state. No OS firewall
access, subprocesses, filesystem operations, elevation, or native backend
selection. A future native implementation needs bounded calls, independent
lease expiry, exclusive ownership and native acceptance before integration.
"""
from dataclasses import dataclass
from enum import Enum
import secrets
import time
from .enforcement import validate_plan
from .ranges import ListError


class State(str, Enum):
    READY = 'READY'
    ACTIVE_SIMULATED = 'ACTIVE_SIMULATED'
    NEVER_STARTED = 'NEVER_STARTED'
    CLEANUP_SIMULATED = 'CLEANUP_SIMULATED'
    STOP_UNCONFIRMED = 'STOP_UNCONFIRMED'


class Ack(str, Enum):
    COMMITTED = 'COMMITTED'
    REJECTED = 'REJECTED'  # authoritative proof no mutation occurred
    UNKNOWN = 'UNKNOWN'
    REMOVED = 'REMOVED'


class Inventory(str, Enum):
    OWNED = 'OWNED'
    ABSENT = 'ABSENT'
    UNKNOWN = 'UNKNOWN'
    FOREIGN = 'FOREIGN'


@dataclass(frozen=True)
class Lease:
    owner: str
    digest: str
    deadline: float


@dataclass(frozen=True)
class Snapshot:
    state: State
    reason: str
    digest: str
    mode: str = 'SIMULATION_ONLY'
    firewall_active: bool = False
    traffic_verified: bool = False


class MemoryBackend:
    """Deterministic fake. Expiry models a native backstop, not actual OS proof."""
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.owned = None
        self.calls = []

    def inventory(self, lease):
        self.calls.append(('inventory', lease))
        if self.owned is not None and self.clock() >= self.owned.deadline:
            self.owned = None
        if self.owned is None:
            return Inventory.ABSENT
        return Inventory.OWNED if self.owned == lease else Inventory.FOREIGN

    def start(self, plan, lease):
        self.calls.append(('start', lease))
        if self.owned is not None:
            return Ack.UNKNOWN
        if self.clock() >= lease.deadline:
            return Ack.REJECTED
        self.owned = lease
        return Ack.COMMITTED

    def stop(self, lease):
        self.calls.append(('stop', lease))
        if self.owned != lease:
            return Ack.UNKNOWN
        self.owned = None
        return Ack.REMOVED


class LifecycleSimulation:
    """Single-owner, one-shot controller for the fake adapter only.

    Serialized calls from a trusted test driver; not thread-safe, not a service.
    No IPC command invokes this. An uncertain commit/cleanup is terminal and
    never retries or deletes foreign state. The driver must call tick; there is
    no background timer or claim of production crash recovery.
    """
    def __init__(self, plan, approved_digest, backend, *, clock=time.monotonic):
        self.plan = validate_plan(plan)
        self.digest = self.plan.digest
        if type(approved_digest) is not str or not secrets.compare_digest(self.digest, approved_digest):
            raise ListError('approved digest mismatch')
        # No arbitrary/native adapter accepted in this milestone.
        if type(backend) is not MemoryBackend:
            raise TypeError('in-memory simulation backend required')
        self.backend = backend
        self.clock = clock
        self.lease = None
        self.state = State.READY
        self.reason = 'not started'

    def snapshot(self):
        return Snapshot(self.state, self.reason, self.digest)

    def _set(self, state, reason):
        self.state, self.reason = state, reason
        return self.snapshot()

    def _unknown(self, reason):
        return self._set(State.STOP_UNCONFIRMED, reason)

    def start(self):
        if self.state is not State.READY:
            raise RuntimeError('one-shot lease already consumed')
        self.lease = Lease(secrets.token_hex(16), self.digest,
                           self.clock() + self.plan.lease_seconds)
        try:
            if self.backend.inventory(self.lease) is not Inventory.ABSENT:
                return self._unknown('pre-start inventory not clear')
            result = self.backend.start(self.plan, self.lease)
            if result is Ack.REJECTED:
                if self.backend.inventory(self.lease) is Inventory.ABSENT:
                    return self._set(State.NEVER_STARTED, 'rejection and absence confirmed in simulation')
                return self._unknown('rejection not supported by inventory')
            if result is not Ack.COMMITTED:
                return self._unknown('commit not confirmed; no blind delete')
            # Even a late success is never given a renewed lease.
            self._set(State.ACTIVE_SIMULATED, 'commit acknowledged in simulation')
            if self.clock() >= self.lease.deadline:
                return self.stop('lease expired during commit')
            if self.backend.inventory(self.lease) is not Inventory.OWNED:
                return self._unknown('commit ownership not confirmed')
            return self.snapshot()
        except Exception:
            return self._unknown('adapter exception during admission or commit')

    def stop(self, reason='cancelled'):
        if self.state is State.READY:
            return self._set(State.NEVER_STARTED, reason)
        if self.state is not State.ACTIVE_SIMULATED:
            return self.snapshot()
        try:
            inventory = self.backend.inventory(self.lease)
            if inventory is Inventory.ABSENT:
                return self._set(State.CLEANUP_SIMULATED, reason + '; absence confirmed in simulation')
            if inventory is not Inventory.OWNED:
                return self._unknown('cleanup ownership not confirmed')
            if self.backend.stop(self.lease) is not Ack.REMOVED:
                return self._unknown('removal not confirmed')
            if self.backend.inventory(self.lease) is not Inventory.ABSENT:
                return self._unknown('post-removal absence not confirmed')
            return self._set(State.CLEANUP_SIMULATED, reason + '; removal and absence confirmed in simulation')
        except Exception:
            return self._unknown('adapter exception during cleanup')

    def tick(self):
        if self.state is not State.ACTIVE_SIMULATED:
            return self.snapshot()
        if self.clock() >= self.lease.deadline:
            return self.stop('lease expired')
        try:
            if self.backend.inventory(self.lease) is not Inventory.OWNED:
                return self._unknown('active ownership lost before expiry')
        except Exception:
            return self._unknown('active inventory unavailable')
        return self.snapshot()

    def disconnect(self):
        return self.stop('client disconnected')

    def shutdown(self):
        return self.stop('service shutdown')
