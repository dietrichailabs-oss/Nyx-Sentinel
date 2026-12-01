"""Bounded, manually approved nftables trial inside an isolated network namespace.
Not a production firewall service; never invoked by the desktop UI.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import signal
import stat
import subprocess
import sys
import time
from nyx_sentinel.enforcement import render_nft
from nyx_sentinel.lab_control import load_approved_plan
from native.linux.table_inventory import parse_table_inventory, find_trial, verify_absent


def system_binary(name):
    for directory in ('/usr/sbin', '/usr/bin', '/sbin', '/bin'):
        path = Path(directory, name)
        if path.is_file():
            target = path.resolve()
            info = target.stat()
            if info.st_uid != 0 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise RuntimeError(f'untrusted {name} binary')
            return str(target)
    raise RuntimeError(f'{name} unavailable')


def nft_call(nft, args, *, batch=None, timeout=30):
    return subprocess.run([nft, *args], input=batch, text=True, capture_output=True,
                          timeout=timeout, check=False)


def verify_isolation():
    if os.geteuid() != 0:
        raise RuntimeError('lab runner requires an authorized administrator')
    if os.stat('/proc/self/ns/net').st_ino == os.stat('/proc/1/ns/net').st_ino:
        raise RuntimeError('refusing PID 1 network namespace')
    ip = system_binary('ip')
    for family in ('-4', '-6'):
        result = subprocess.run([ip, '-j', family, 'route', 'show', 'table', 'all'],
                                capture_output=True, text=True, check=True, timeout=5)
        if any(r.get('dst') in ('default', '0.0.0.0/0', '::/0') for r in json.loads(result.stdout)):
            raise RuntimeError('refusing lab namespace with a default route')


def read_inventory(nft):
    result = nft_call(nft, ['-j', '-a', 'list', 'tables'], timeout=10)
    if result.returncode:
        raise RuntimeError('nft table inventory unavailable')
    return parse_table_inventory(result.stdout)


def run_trial(plan, nft, *, supervisor_pid=None):
    table = 'nyx_sentinel_' + secrets.token_hex(8)
    batch = render_nft(plan, table)
    stop_requested = False

    def orphaned():
        return supervisor_pid is not None and os.getppid() != supervisor_pid

    def stop(signum, frame):
        # Do not interrupt a transaction or erase its result before we can
        # decide whether we own the table. Lease expiry is a hard-kill backstop.
        nonlocal stop_requested
        stop_requested = True

    previous_handlers = {sig: signal.signal(sig, stop) for sig in (signal.SIGINT, signal.SIGTERM)}
    identity = None
    try:
        checked = nft_call(nft, ['--check', '-f', '-'], batch=batch)
        if checked.returncode:
            raise RuntimeError('nft preflight rejected: ' + checked.stderr.strip())
        if stop_requested or orphaned():
            print('CANCELLED_BEFORE_COMMIT', flush=True)
            return 2
        # Guard against route changes between initial admission and commit.
        verify_isolation()
        if stop_requested or orphaned():
            print('CANCELLED_BEFORE_COMMIT', flush=True)
            return 2
        try:
            if find_trial(read_inventory(nft), table) is not None:
                raise ValueError('trial name already exists')
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            raise RuntimeError(f'PRECOMMIT_INVENTORY_STOP {table}') from exc
        if stop_requested or orphaned():
            print('CANCELLED_BEFORE_COMMIT', flush=True)
            return 2
        # The local wait is bounded from before commit, not after its ACK.
        deadline = time.monotonic() + plan.lease_seconds
        try:
            result = nft_call(nft, ['-f', '-'], batch=batch)
        except (OSError, subprocess.TimeoutExpired) as exc:
            # A timeout may occur after the kernel accepted the transaction.
            # Do not delete an unconfirmed table: name alone cannot establish
            # ownership in the presence of a conflicting privileged process.
            raise RuntimeError(f'COMMIT_UNCONFIRMED {table}; inspect in lab; timed entries are backstop') from exc
        if result.returncode:
            raise RuntimeError(f'COMMIT_UNCONFIRMED {table}: {result.stderr.strip()}')
        try:
            identity = find_trial(read_inventory(nft), table)
            if identity is None:
                raise ValueError('new table missing')
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            raise RuntimeError(f'COMMIT_UNCONFIRMED {table}; identity not established; timed entries are backstop') from exc
        if not orphaned():
            print(f'TRIAL_TABLE_COMMITTED {table}; handle {identity.handle}; packet proof still required', flush=True)
        while not stop_requested and not orphaned() and time.monotonic() < deadline:
            time.sleep(min(0.2, max(0, deadline - time.monotonic())))
    finally:
        try:
            if identity is not None:
                try:
                    verify_isolation()
                    current = find_trial(read_inventory(nft), table)
                    if current != identity:
                        raise ValueError('table identity changed or missing; no deletion attempted')
                    # Target the observed handle, not a reused table name. This is
                    # not an atomic compare-and-delete against a privileged peer.
                    result = nft_call(nft, ['delete', 'table', 'inet', 'handle', str(identity.handle)], timeout=10)
                    if result.returncode:
                        raise RuntimeError('delete command failed')
                    if not verify_absent(read_inventory(nft), identity):
                        raise ValueError('trial name or handle remains present')
                except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                    raise RuntimeError(f'CLEANUP_UNCONFIRMED {table}; inspect in lab; no automatic retry') from exc
                # A dead supervisor has closed the report pipe. Independent
                # inventory/traffic evidence, not a missing marker, is required.
                if not orphaned():
                    print('TRIAL_TABLE_REMOVED; verify actual connectivity separately', flush=True)
        finally:
            for sig, handler in previous_handlers.items():
                signal.signal(sig, handler)
    return 0


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('plan', type=Path)
    parser.add_argument('--approve-digest', required=True)
    parser.add_argument('--isolated-lab', action='store_true', required=True)
    parser.add_argument('--supervisor-pid', type=int,
                        help='optional direct parent PID for authenticated one-shot worker')
    args = parser.parse_args()
    verify_isolation()
    if args.supervisor_pid is not None and (args.supervisor_pid <= 1 or
                                            os.getppid() != args.supervisor_pid):
        raise RuntimeError('authenticated supervisor identity mismatch')
    plan = load_approved_plan(args.plan, args.approve_digest)
    nft = system_binary('nft')
    return run_trial(plan, nft, supervisor_pid=args.supervisor_pid)


if __name__ == '__main__':
    try:
        raise SystemExit(run())
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        print(f'TRIAL_STOP: {exc}', file=sys.stderr, flush=True)
        raise SystemExit(2)
