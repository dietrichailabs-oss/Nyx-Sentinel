"""Actual kernel notifications in a new disposable user/network namespace.
No nftables calls. No ambient host changes. Invoke using the launcher below.
"""
import argparse
import os
import select
import subprocess
import sys
import time
from pathlib import Path
from native.linux.network_events import NetworkChangeLatch, NAMES, classify_notification, MAX_DATAGRAM

ROOT = Path(__file__).resolve().parents[1]


def observer(quiet, expected):
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
    for key in ('CapEff', 'CapPrm', 'CapBnd', 'CapAmb'):
        if int(status[key].strip(), 16):
            raise RuntimeError('observer retained capability: ' + key)
    if status['NoNewPrivs'].strip() != '1':
        raise RuntimeError('NoNewPrivs missing')
    with NetworkChangeLatch() as latch:
        print('READY', flush=True)
        event = latch.poll(0.35 if quiet else 3)
        if quiet:
            if event is not None:
                raise RuntimeError(f'unexpected event {event}')
            latch.close()
            assert latch.poll(0).reason == 'observer closed'
            print('QUIET CLOSED_STICKY', flush=True)
        else:
            if event is None:
                raise RuntimeError('no native notification')
            assert latch.poll(0) == event
            if event.reason != 'network notification':
                raise RuntimeError(f'not a normal notification: {event}')
            # The production latch stays invalid forever. Test-only draining
            # of its underlying socket verifies the requested event type even
            # if a related route notification arrives first.
            types = set(event.message_types)
            deadline = time.monotonic() + 2
            while expected not in types and time.monotonic() < deadline:
                latch._socket.settimeout(max(0.001, deadline - time.monotonic()))
                try:
                    raw, _, flags, sender = latch._socket.recvmsg(MAX_DATAGRAM)
                except TimeoutError:
                    break
                extra = classify_notification(raw, flags, sender)
                if extra.reason != 'network notification':
                    raise RuntimeError(f'unexpected subsequent notification: {extra}')
                types.update(extra.message_types)
            assert latch.poll(0) == event
            print('EVENT ' + ' '.join(map(str, sorted(types))), flush=True)


def parent(outer, outer_user):
    inner = os.readlink('/proc/self/ns/net')
    if outer == inner or outer_user == os.readlink('/proc/self/ns/user'):
        raise RuntimeError('refusing ambient namespace')
    mapping = Path('/proc/self/uid_map').read_text().split()
    if len(mapping) != 3 or mapping[0] != '0' or mapping[2] != '1':
        raise RuntimeError('single-ID mapped user namespace required')
    # Launcher enters a fresh user + net namespace. Confirm no other interface
    # or routes before making changes; no default route is ever added.
    def ip(*args):
        return subprocess.check_output(['/usr/sbin/ip', *args], text=True, timeout=5)
    import json
    if {r['ifname'] for r in json.loads(ip('-j', 'link', 'show'))} != {'lo'}:
        raise RuntimeError('unexpected preexisting interface')
    for family in ('-4', '-6'):
        if json.loads(ip('-j', family, 'route', 'show', 'table', 'all')):
            raise RuntimeError('unexpected preexisting routes')
    print(f'outer={outer} isolated={inner}; no initial routes; observer capability sets all zero', flush=True)
    def run_case(label, command, expected):
        args = ['/usr/bin/setpriv', '--bounding-set=-all', '--inh-caps=-all', '--ambient-caps=-all', '--no-new-privs', sys.executable, str(Path(__file__).resolve()), '--observer']
        if command is None:
            args.append('--quiet')
        else:
            args.extend(['--expected', str(expected)])
        proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=ROOT)
        try:
            if not select.select([proc.stdout], [], [], 5)[0] or proc.stdout.readline().strip() != 'READY':
                raise RuntimeError('observer did not become ready')
            if command is not None:
                ip(*command)
            out, err = proc.communicate(timeout=6)
            if proc.returncode:
                raise RuntimeError(f'observer failed: {out} {err}')
            if expected is None:
                assert out.strip() == 'QUIET CLOSED_STICKY', out
                detail = out.strip()
            else:
                assert out.startswith('EVENT '), out
                types = {int(x) for x in out.split()[1:]}
                assert expected in types, (label, expected, types)
                detail = ','.join(NAMES.get(t, str(t)) for t in sorted(types))
            print(f'PASS {label}: {detail}', flush=True)
        finally:
            if proc.poll() is None:
                proc.kill(); proc.communicate(timeout=5)
    run_case('quiet / closed latch', None, None)
    run_case('link up', ('link','set','lo','up'), 16)
    # IPv6 DAD and automatic routes can introduce unrelated notifications.
    # Configure the test interface once, let it settle, then subscribe anew.
    time.sleep(2)
    run_case('IPv4 address add', ('-4','addr','add','192.0.2.1/32','dev','lo'), 20)
    run_case('IPv4 address delete', ('-4','addr','del','192.0.2.1/32','dev','lo'), 21)
    run_case('IPv6 address add', ('-6','addr','add','2001:db8::1/128','dev','lo','nodad'), 20)
    run_case('IPv6 address delete', ('-6','addr','del','2001:db8::1/128','dev','lo'), 21)
    run_case('IPv4 route add', ('-4','route','add','192.0.2.0/24','dev','lo'), 24)
    run_case('IPv4 route delete', ('-4','route','del','192.0.2.0/24','dev','lo'), 25)
    run_case('IPv6 route add', ('-6','route','add','2001:db8::/64','dev','lo'), 24)
    run_case('IPv6 route delete', ('-6','route','del','2001:db8::/64','dev','lo'), 25)
    run_case('IPv4 rule add', ('-4','rule','add','pref','12345','from','192.0.2.0/24','lookup','123'), 32)
    run_case('IPv4 rule delete', ('-4','rule','del','pref','12345'), 33)
    run_case('IPv6 rule add', ('-6','rule','add','pref','12345','from','2001:db8::/64','lookup','123'), 32)
    run_case('IPv6 rule delete', ('-6','rule','del','pref','12345'), 33)
    print('14/14 actual kernel notification and latch cases PASS')

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--outer-net'); p.add_argument('--outer-user'); p.add_argument('--observer', action='store_true'); p.add_argument('--quiet', action='store_true'); p.add_argument('--expected', type=int)
    a = p.parse_args()
    if a.observer:
        observer(a.quiet, a.expected)
    elif a.outer_net and a.outer_user:
        parent(a.outer_net, a.outer_user)
    else:
        p.error('use the isolated launcher')
