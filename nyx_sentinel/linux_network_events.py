"""Read-only Linux route-netlink invalidation latch for a future policy owner.

Subscribe BEFORE collecting essential endpoint inventory. Any change, message
loss, unexpected sender or socket failure permanently invalidates the latch.
Quiet only means no notification observed; it is not an atomic inventory proof.
No packet capture, payload retention, netlink requests or firewall operations.
Read-only observation; the isolated authenticated service also uses the latch
as a one-shot settlement trigger. No production service authorization.
"""
from __future__ import annotations
from dataclasses import dataclass
import math
import socket
import struct
import sys

# Linux UAPI rtnetlink.h: multicast group IDs (not bit values).
GROUPS = (1, 5, 7, 8, 9, 11, 18, 19, 24, 25, 32)
NAMES = {16: 'NEWLINK', 17: 'DELLINK', 20: 'NEWADDR', 21: 'DELADDR',
         24: 'NEWROUTE', 25: 'DELROUTE', 32: 'NEWRULE', 33: 'DELRULE',
         80: 'NEWNETCONF', 81: 'DELNETCONF', 104: 'NEWNEXTHOP', 105: 'DELNEXTHOP'}
HEADER = struct.Struct('=IHHII')
MAX_DATAGRAM = 65536


@dataclass(frozen=True)
class Invalidation:
    reason: str
    message_types: tuple[int, ...] = ()


def classify_notification(raw: bytes, flags: int, sender: tuple) -> Invalidation:
    # sockaddr_nl source port, not nlmsg_pid, identifies the sender.
    if not isinstance(sender, tuple) or len(sender) != 2 or sender[0] != 0:
        return Invalidation('unexpected sender')
    if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
        return Invalidation('truncated notification')
    if not raw or len(raw) > MAX_DATAGRAM:
        return Invalidation('invalid datagram size')
    offset = 0
    types = []
    while offset < len(raw):
        if len(raw) - offset < HEADER.size:
            return Invalidation('malformed notification')
        length, kind, _, _, _ = HEADER.unpack_from(raw, offset)
        if length < HEADER.size or length > len(raw) - offset:
            return Invalidation('malformed notification')
        types.append(kind)
        end = offset + length
        aligned = offset + ((length + 3) & ~3)
        if aligned > len(raw) and end != len(raw):
            return Invalidation('malformed alignment')
        offset = min(aligned, len(raw))
    # Any message, even an unknown type, is a conservative invalidation.
    return Invalidation('netlink error or loss' if any(t < 16 for t in types)
                        else 'network notification', tuple(types))


class NetworkChangeLatch:
    """Single-owner latch. No reset/rearm; rebuild inventory with a new socket.

    Call poll(0) before consuming a snapshot or poll(timeout) in a supervisor.
    Does not make a check and subsequent firewall commit atomic. Owner must
    independently handle loss, rollback, periodic reconciliation and DNS/VPN
    or namespace changes not represented by these notifications.
    """
    def __init__(self):
        if sys.platform != 'linux':
            raise OSError('Linux route netlink required')
        self._event = None
        self._socket = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
        try:
            self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 262144)
            self._socket.bind((0, 0))
            # SOL_NETLINK=270, NETLINK_ADD_MEMBERSHIP=1. Never set NO_ENOBUFS.
            for group in GROUPS:
                self._socket.setsockopt(270, 1, group)
        except BaseException:
            self._socket.close()
            raise

    def poll(self, timeout=0.0):
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 <= timeout <= 5:
            raise ValueError('timeout must be 0..5 seconds')
        if self._event is not None:
            return self._event
        try:
            self._socket.settimeout(timeout)
            raw, _, flags, sender = self._socket.recvmsg(MAX_DATAGRAM)
            self._event = classify_notification(raw, flags, sender)
        except (BlockingIOError, TimeoutError):
            return None
        except OSError as exc:
            self._event = Invalidation('receive failure errno=' + str(exc.errno))
        return self._event

    def close(self):
        self._socket.close()
        if self._event is None:
            self._event = Invalidation('observer closed')

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
