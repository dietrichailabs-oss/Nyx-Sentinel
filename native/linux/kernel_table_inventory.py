"""Independent read-only NFNETLINK table identity inventory for isolated labs.

Only NFT_MSG_GETTABLE with NLM_F_DUMP is sent. No deletion, rule mutation,
activation, or privilege elevation. Absence of known identity is not packet
recovery or proof of ownership. Requires kernel-authorized CAP_NET_ADMIN in
calling network namespace. An incomplete dump is always an error.
"""
from __future__ import annotations
import argparse
from dataclasses import asdict
import json
import os
import secrets
import socket
import struct
import sys
import time
from native.linux.table_inventory import TableIdentity, MAX_TABLES

# Linux UAPI: NETLINK_NETFILTER, NFNL_SUBSYS_NFTABLES, NFT_MSG_GETTABLE.
NETLINK_NETFILTER = 12
GETTABLE, NEWTABLE = 0xA01, 0xA00
HDR = struct.Struct('=IHHII')
ATTR = struct.Struct('=HH')
FAMILIES = {1:'inet', 2:'ip', 3:'arp', 5:'netdev', 7:'bridge', 10:'ip6'}
MAX_BYTES = 4 * 1024 * 1024


class KernelInventoryError(RuntimeError):
    pass


def align(n):
    return (n + 3) & ~3


def _attrs(payload):
    result = {}
    while payload:
        if len(payload) < ATTR.size:
            raise KernelInventoryError('short attribute header')
        n, kind = ATTR.unpack_from(payload)
        if n < ATTR.size or align(n) > len(payload):
            raise KernelInventoryError('invalid attribute length')
        base = kind & 0x3fff
        if base in result or base not in range(1, 8) or kind & 0x8000:
            raise KernelInventoryError('duplicate or unsupported table attribute')
        result[base] = payload[ATTR.size:n]
        payload = payload[align(n):]
    return result


def _table(payload):
    if len(payload) < 4 or payload[0] not in FAMILIES or payload[1] != 0:
        raise KernelInventoryError('invalid nfgen table header')
    attrs = _attrs(payload[4:])
    name, handle = attrs.get(1, b''), attrs.get(4, b'')
    if not 2 <= len(name) <= 256 or name[-1:] != b'\0' or b'\0' in name[:-1] or len(handle) != 8:
        raise KernelInventoryError('invalid table identity fields')
    try:
        name = name[:-1].decode('utf-8', 'strict')
    except UnicodeError as exc:
        raise KernelInventoryError('invalid table name encoding') from exc
    handle = struct.unpack('!Q', handle)[0]
    if not handle or any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise KernelInventoryError('invalid table identity')
    return TableIdentity(FAMILIES[payload[0]], name, handle)


class Dump:
    def __init__(self, seq, port):
        self.seq, self.port = seq, port
        self.tables = []
        self.names, self.handles = set(), set()
        self.total = 0
        self.done = False

    def feed(self, data, sender, flags=0):
        if self.done or not data or sender != (0, 0) or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
            raise KernelInventoryError('invalid sender, truncation or completion')
        self.total += len(data)
        if self.total > MAX_BYTES:
            raise KernelInventoryError('kernel dump exceeds byte ceiling')
        while data:
            if len(data) < HDR.size:
                raise KernelInventoryError('short netlink header')
            n, kind, fl, seq, port = HDR.unpack_from(data)
            if n < HDR.size or align(n) > len(data) or seq != self.seq or port != self.port:
                raise KernelInventoryError('invalid netlink framing or correlation')
            if not fl & 2 or fl & (0x10 | 0x20):
                raise KernelInventoryError('not a complete unfiltered multipart dump')
            payload, data = data[HDR.size:n], data[align(n):]
            if kind == 3:  # NLMSG_DONE, including explicit signed kernel status.
                if data or len(payload) != 4 or struct.unpack('=i', payload)[0] != 0:
                    raise KernelInventoryError('unsuccessful or ambiguous dump termination')
                self.done = True
            elif kind == NEWTABLE:
                item = _table(payload)
                nk, hk = (item.family, item.name), (item.family, item.handle)
                if nk in self.names or hk in self.handles or len(self.tables) >= MAX_TABLES:
                    raise KernelInventoryError('duplicate or excessive table identity')
                self.names.add(nk); self.handles.add(hk); self.tables.append(item)
            else:
                # Kernel NLMSG_ERROR (including EPERM), overrun, or unknown
                # replies cannot be interpreted as an empty inventory.
                raise KernelInventoryError(f'unexpected netlink reply type {kind}')

    def result(self):
        if not self.done:
            raise KernelInventoryError('incomplete kernel dump')
        return tuple(self.tables)


def read_kernel_tables(timeout=3.0):
    if not 0 < timeout <= 5:
        raise KernelInventoryError('invalid timeout')
    before = os.stat('/proc/thread-self/ns/net')
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER) as sock:
        sock.bind((0, 0))
        port, seq = sock.getsockname()[0], secrets.randbelow(2**32-1)+1
        dump = Dump(seq, port)
        # nfgenmsg: AF_UNSPEC, NFNETLINK_V0, res_id=0. Only this fixed GET
        # operation exists; no API for sending arbitrary message types.
        request = HDR.pack(20, GETTABLE, 0x301, seq, port) + b'\0'*4
        deadline = time.monotonic() + timeout
        sock.settimeout(timeout)
        if sock.sendto(request, (0, 0)) != len(request):
            raise KernelInventoryError('short GETTABLE send')
        while not dump.done:
            left = deadline - time.monotonic()
            if left <= 0:
                raise KernelInventoryError('kernel dump deadline')
            sock.settimeout(left)
            raw, _, flags, sender = sock.recvmsg(65536)
            dump.feed(raw, sender, flags)
    after = os.stat('/proc/thread-self/ns/net')
    if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
        raise KernelInventoryError('network namespace changed')
    return dump.result()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--read-only-lab', action='store_true', required=True)
    p.parse_args()
    try:
        print(json.dumps({'status':'READ_ONLY_TABLE_INVENTORY',
                          'tables':[asdict(t) for t in read_kernel_tables()]}, sort_keys=True))
    except (OSError, KernelInventoryError) as exc:
        print(f'KERNEL_INVENTORY_STOP: {exc}', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
