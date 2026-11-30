"""Cooperative, event-driven lifecycle trial. In-memory fake ONLY.

No threads, OS adapter, IPC, firewall access or privilege boundary. The test
operator completes queued fake operations separately from controller ticks.
This models a future nonblocking adapter contract, not real async OS I/O.
"""
from dataclasses import dataclass
from enum import Enum
import math
import secrets
import time

from .enforcement import validate_plan
from .lifecycle_sim import Ack, Inventory, Lease
from .ranges import ListError


class Phase(str, Enum):
    READY = 'READY'
    PREFLIGHT = 'PREFLIGHT'
    COMMIT_PENDING = 'COMMIT_PENDING'
    VERIFY_COMMIT = 'VERIFY_COMMIT'
    VERIFY_REJECTION = 'VERIFY_REJECTION'
    ACTIVE_SIMULATED = 'ACTIVE_SIMULATED'
    CHECK_ACTIVE = 'CHECK_ACTIVE'
    CHECK_CLEANUP = 'CHECK_CLEANUP'
    REMOVE_PENDING = 'REMOVE_PENDING'
    VERIFY_REMOVAL = 'VERIFY_REMOVAL'
    NEVER_STARTED = 'NEVER_STARTED'
    CLEANUP_SIMULATED = 'CLEANUP_SIMULATED'
    STOP_UNCONFIRMED = 'STOP_UNCONFIRMED'


class Operation(str, Enum):
    INVENTORY = 'INVENTORY'
    COMMIT = 'COMMIT'
    REMOVE = 'REMOVE'


@dataclass(frozen=True, slots=True)
class Ticket:
    id: str
    operation: Operation
    lease: Lease
    deadline: float  # operation reply deadline, not a renewed lease


@dataclass(frozen=True, slots=True)
class Reply:
    ticket: Ticket
    result: Ack | Inventory


@dataclass(frozen=True, slots=True)
class Status:
    phase: Phase
    reason: str
    digest: str
    cancel_requested: bool
    mode: str = 'DEFERRED_SIMULATION_ONLY'
    firewall_active: bool = False
    traffic_verified: bool = False


class DeferredMemoryBackend:
    """Explicit completion fake: begin queues, poll never waits.

    A timeout does not imply abort. A queued operation can settle after the
    controller has failed closed. Mutation checks lease expiry and ownership
    at completion; these are model assumptions, not native guarantees.
    """
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.owned = None
        self.pending = None
        self.reply = None
        self.calls = []

    def _expire(self):
        if self.owned is not None and self.clock() >= self.owned.deadline:
            self.owned = None

    def begin(self, ticket):
        if self.pending is not None or self.reply is not None:
            raise RuntimeError('one operation in flight')
        self.calls.append(ticket)
        self.pending = ticket

    def complete(self):
        """Test driver only; simulate completion even after reply timeout."""
        if self.pending is None:
            raise RuntimeError('no operation in flight')
        ticket = self.pending
        self._expire()
        if ticket.operation is Operation.INVENTORY:
            result = (Inventory.ABSENT if self.owned is None else
                      Inventory.OWNED if self.owned == ticket.lease else Inventory.FOREIGN)
        elif ticket.operation is Operation.COMMIT:
            if self.owned is not None:
                result = Ack.UNKNOWN
            elif self.clock() >= ticket.lease.deadline:
                result = Ack.REJECTED
            else:
                self.owned = ticket.lease
                result = Ack.COMMITTED
        elif ticket.operation is Operation.REMOVE:
            # Ownership checked at the mutation itself, not just preflight.
            if self.owned != ticket.lease:
                result = Ack.UNKNOWN
            else:
                self.owned = None
                result = Ack.REMOVED
        else:
            raise RuntimeError('invalid fake operation')
        self.pending = None
        self.reply = Reply(ticket, result)
        return self.reply

    def poll(self):
        reply, self.reply = self.reply, None
        return reply


_TERMINAL = {Phase.NEVER_STARTED, Phase.CLEANUP_SIMULATED, Phase.STOP_UNCONFIRMED}


class DeferredLifecycle:
    """One-shot state machine, single serialized event-loop caller.

    Cancel is sticky and does not treat pending commit as absence. No new
    operation until the prior reply is settled and correlated. Unknown or
    timed-out outcomes are terminal; no automatic retry or blind removal.
    A real adapter must provide independent expiry, cancellation/settlement,
    nonblocking I/O, bounded calls and atomic ownership-checked mutation.
    """
    def __init__(self, plan, approved_digest, backend, *, clock=time.monotonic,
                 operation_timeout=2.0):
        self.plan = validate_plan(plan)
        self.digest = self.plan.digest
        if type(approved_digest) is not str or not secrets.compare_digest(self.digest, approved_digest):
            raise ListError('approved digest mismatch')
        if type(backend) is not DeferredMemoryBackend:
            raise TypeError('deferred memory fake required')
        if type(operation_timeout) not in (int, float) or not math.isfinite(operation_timeout) or not 0 < operation_timeout <= 5:
            raise ValueError('operation timeout must be within (0, 5] seconds')
        self.backend, self.clock = backend, clock
        self.operation_timeout = operation_timeout
        self.lease = self.ticket = None
        self.phase = Phase.READY
        self.reason = 'not started'
        self.cancel_reason = None

    def snapshot(self):
        return Status(self.phase, self.reason, self.digest, self.cancel_reason is not None)

    def _set(self, phase, reason):
        self.phase, self.reason = phase, reason
        return self.snapshot()

    def _unknown(self, reason):
        # Retain outstanding ticket as evidence; do not consume late replies.
        return self._set(Phase.STOP_UNCONFIRMED, reason)

    def _begin(self, operation, phase):
        if self.ticket is not None:
            return self._unknown('overlapping operations refused')
        self.ticket = Ticket(secrets.token_hex(16), operation, self.lease,
                             self.clock() + self.operation_timeout)
        self._set(phase, 'awaiting ' + operation.value.lower())
        try:
            self.backend.begin(self.ticket)
        except Exception:
            return self._unknown('operation submission uncertain')
        return self.snapshot()

    def start(self):
        if self.phase is not Phase.READY:
            raise RuntimeError('one-shot lease already consumed')
        self.lease = Lease(secrets.token_hex(16), self.digest,
                           self.clock() + self.plan.lease_seconds)
        return self._begin(Operation.INVENTORY, Phase.PREFLIGHT)

    def cancel(self, reason='cancelled'):
        if self.phase in _TERMINAL:
            return self.snapshot()
        if self.cancel_reason is None:
            self.cancel_reason = reason
        if self.phase is Phase.READY:
            return self._set(Phase.NEVER_STARTED, self.cancel_reason)
        # Do not send REMOVE concurrently with an unconfirmed COMMIT.
        if self.phase is Phase.ACTIVE_SIMULATED:
            return self._begin(Operation.INVENTORY, Phase.CHECK_CLEANUP)
        return self.snapshot()

    def disconnect(self):
        return self.cancel('client disconnected')

    def shutdown(self):
        return self.cancel('service shutdown')

    def tick(self):
        if self.phase in _TERMINAL or self.phase is Phase.READY:
            return self.snapshot()
        if self.clock() >= self.lease.deadline:
            self.cancel('lease expired')
            if self.phase in _TERMINAL:
                return self.snapshot()
        if self.phase is Phase.ACTIVE_SIMULATED:
            return self._begin(Operation.INVENTORY, Phase.CHECK_ACTIVE)
        if self.ticket is None:
            return self._unknown('missing operation ticket')
        if self.clock() >= self.ticket.deadline:
            return self._unknown('operation reply deadline exceeded; settlement unknown')
        try:
            reply = self.backend.poll()
        except Exception:
            return self._unknown('operation polling failed')
        # Do not accept even a reply returned after its absolute deadline.
        if self.clock() >= self.ticket.deadline:
            return self._unknown('operation reply arrived too late')
        if self.clock() >= self.lease.deadline and self.cancel_reason is None:
            self.cancel_reason = 'lease expired'
        if reply is None:
            return self.snapshot()
        if (type(reply) is not Reply or type(reply.ticket) is not Ticket
                or reply.ticket.operation is not self.ticket.operation
                or type(reply.ticket.lease) is not Lease or reply.ticket != self.ticket):
            return self._unknown('reply correlation failed')
        self.ticket = None
        return self._settled(reply.result)

    def _settled(self, result):
        phase = self.phase
        if phase is Phase.PREFLIGHT:
            if result is not Inventory.ABSENT:
                return self._unknown('preflight inventory not clear')
            if self.cancel_reason is not None:
                return self._set(Phase.NEVER_STARTED, self.cancel_reason + '; no commit submitted')
            return self._begin(Operation.COMMIT, Phase.COMMIT_PENDING)
        if phase is Phase.COMMIT_PENDING:
            if result is Ack.COMMITTED:
                return self._begin(Operation.INVENTORY, Phase.VERIFY_COMMIT)
            if result is Ack.REJECTED:
                return self._begin(Operation.INVENTORY, Phase.VERIFY_REJECTION)
            return self._unknown('commit settlement not confirmed')
        if phase is Phase.VERIFY_REJECTION:
            if result is Inventory.ABSENT:
                return self._set(Phase.NEVER_STARTED, 'rejection and absence confirmed in simulation')
            return self._unknown('rejection not supported by inventory')
        if phase in (Phase.VERIFY_COMMIT, Phase.CHECK_ACTIVE, Phase.CHECK_CLEANUP):
            if self.cancel_reason is not None:
                if result is Inventory.ABSENT:
                    return self._set(Phase.CLEANUP_SIMULATED, self.cancel_reason + '; settled absence confirmed in simulation')
                if result is Inventory.OWNED:
                    return self._begin(Operation.REMOVE, Phase.REMOVE_PENDING)
                return self._unknown('cleanup ownership not confirmed')
            if result is Inventory.OWNED:
                return self._set(Phase.ACTIVE_SIMULATED, 'ownership confirmed in simulation')
            return self._unknown('active ownership not confirmed')
        if phase is Phase.REMOVE_PENDING:
            if result is Ack.REMOVED:
                return self._begin(Operation.INVENTORY, Phase.VERIFY_REMOVAL)
            return self._unknown('removal settlement not confirmed')
        if phase is Phase.VERIFY_REMOVAL:
            if result is Inventory.ABSENT:
                return self._set(Phase.CLEANUP_SIMULATED, 'removal and absence confirmed in simulation')
            return self._unknown('post-removal absence not confirmed')
        return self._unknown('unexpected settlement phase')
