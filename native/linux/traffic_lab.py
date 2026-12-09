"""Engineering traffic proof: two temporary, disconnected Linux namespaces.
Requires root, iproute2, nftables, and CAP_NET_ADMIN. No external networking.
Run only on an authorized disposable Linux test host with trusted source.
"""
from __future__ import annotations
import argparse
from ipaddress import ip_network
import json
import os
from pathlib import Path
import secrets
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from nyx_sentinel.country import CountryStore, MAX_DOWNLOAD_BYTES, parse_country
from nyx_sentinel.enforcement import build_plan
from nyx_sentinel.lab_control import encode_plan
from nyx_sentinel.ranges import parse_list
from lab_trial import system_binary
from native.linux.authenticated_trial import bounded_line
from native.linux.table_inventory import parse_table_inventory, find_trial, verify_absent, TableIdentity
from native.linux.drop_counters import read_snapshot, counter_delta

ROOT = Path(__file__).resolve().parents[2]
# Public-form addresses used only in an air-gapped veth lab; never routed to
# their real owners. No external interface, default route or bridge is created.
A4, B4, C4 = '11.254.254.1', '11.254.254.2', '11.254.254.3'
A6, B6, C6 = '2606:4700:ffff:abcd::1', '2606:4700:ffff:abcd::2', '2606:4700:ffff:abcd::3'
SERVER = r'''
import socket, sys
addr, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET6 if ':' in addr else socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((addr, port)); s.listen(8); print('READY', flush=True)
while True:
    c, _ = s.accept()
    with c: c.sendall(b'NYX-LAB')
'''
CLIENT = r'''
import socket, sys
with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1.0,
                              source_address=(sys.argv[3], 0)) as s:
    s.settimeout(1.0)
    assert s.recv(32) == b'NYX-LAB'
'''


# One datagram, no response, explicit source address. TCP probes alone cannot
# distinguish which direction dropped a packet because the handshake is two-way.
UDP_RECEIVER = r'''
import socket, sys
addr, sender, nonce = sys.argv[1:4]
family = socket.AF_INET6 if ':' in addr else socket.AF_INET
with socket.socket(family, socket.SOCK_DGRAM) as s:
    s.bind((addr, 0)); s.settimeout(3.0)
    print('READY ' + str(s.getsockname()[1]), flush=True)
    try:
        data, peer = s.recvfrom(128)
    except TimeoutError:
        print('TIMEOUT', flush=True); raise SystemExit(3)
    if peer[0] != sender or data != nonce.encode('ascii'):
        print('UNEXPECTED_DATAGRAM', flush=True); raise SystemExit(4)
    print('RECEIVED ' + nonce, flush=True)
'''
UDP_SENDER = r'''
import errno, socket, sys
src, dst, port, nonce = sys.argv[1:5]
family = socket.AF_INET6 if ':' in src else socket.AF_INET
with socket.socket(family, socket.SOCK_DGRAM) as s:
    s.bind((src, 0)); s.settimeout(1.0)
    data = nonce.encode('ascii')
    try:
        count = s.sendto(data, (dst, int(port)))
    except OSError as exc:
        if exc.errno != errno.EPERM:
            raise
        print('SEND_EPERM', flush=True); raise SystemExit(7)
    if count != len(data):
        raise RuntimeError('short datagram send')
'''

# Separate real unprivileged process, intentionally independent from the
# server's Python protocol implementation. Never imports the privileged code.
AUTH_CLIENT = r'''
import json, os, re, socket, struct, sys
directory, digest, count, lease, mode = sys.argv[1:]
count, lease = int(count), int(lease)
assert os.geteuid() in (65533, 65534) and os.getegid() == 65534
with open('/proc/self/status') as f:
    caps = dict(line.split(':', 1) for line in f if line.startswith(('CapEff:', 'CapPrm:')))
assert all(int(caps[k], 16) == 0 for k in ('CapEff', 'CapPrm'))
def exact(s, n):
    raw = b''
    while len(raw) < n:
        part = s.recv(n - len(raw))
        if not part:
            raise EOFError('closed')
        raw += part
    return raw
def request(s, obj):
    raw = json.dumps(obj, separators=(',', ':')).encode('ascii')
    s.sendall(struct.pack('!I', len(raw)) + raw)
    n, = struct.unpack('!I', exact(s, 4))
    assert 0 < n <= 4096
    return json.loads(exact(s, n))
def expect_closed(s, obj):
    try:
        request(s, obj)
    except (EOFError, ConnectionResetError, BrokenPipeError):
        return
    raise RuntimeError('unexpected response to unauthorized request')
def expected(state, challenge=None):
    return dict(state=state, digest=digest, challenge=challenge,
                prefix_count=count, lease_seconds=lease,
                mode='ISOLATED_NATIVE_LAB', traffic_verified=False)
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
    s.settimeout(25)
    s.connect(directory + '/review.sock')
    pid, uid, gid = struct.unpack('iII', s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    assert pid > 0 and uid == 0
    if mode == 'wrong-uid':
        expect_closed(s, {'op': 'status'})
        print('CLIENT_WRONG_UID_REFUSED', flush=True)
    else:
        status = request(s, {'op': 'status'})
        challenge = status['challenge']
        assert isinstance(challenge, str) and re.fullmatch('[a-f0-9]{64}', challenge)
        assert status == expected('READY_FOR_REVIEW', challenge)
        request_obj = dict(op='activate', digest=digest, challenge=challenge)
        if mode in ('wrong-digest', 'wrong-challenge'):
            field = 'digest' if mode == 'wrong-digest' else 'challenge'
            value = request_obj[field]
            request_obj[field] = ('1' if value[0] == '0' else '0') + value[1:]
            expect_closed(s, request_obj)
            print('CLIENT_ACTIVATION_REFUSED', flush=True)
        else:
            assert request(s, request_obj) == expected('ACTIVE_REPORTED')
            print('CLIENT_ACTIVE_REPORTED', flush=True)
            assert sys.stdin.readline() == mode + '\n'
            if mode == 'cancel':
                assert request(s, {'op': 'cancel'}) == expected('CANCELLED')
                print('CLIENT_CANCELLED', flush=True)
            elif mode == 'disconnect':
                print('CLIENT_DISCONNECTED', flush=True)
            elif mode == 'signal':
                assert s.recv(1) == b''
                print('CLIENT_SERVICE_STOPPED', flush=True)
            else:
                raise RuntimeError('invalid test mode')
'''



# Exercise the reusable application-side client in the real cancel trial.
# Other trials retain the independent raw protocol client, including refusals.
APP_AUTH_CLIENT = r'''
import os, sys
directory, digest, count, lease = sys.argv[1:]
assert os.geteuid() == 65534 and os.getegid() == 65534
with open('/proc/self/status') as f:
    caps = dict(line.split(':', 1) for line in f if line.startswith(('CapEff:', 'CapPrm:')))
assert all(int(caps[k], 16) == 0 for k in ('CapEff', 'CapPrm'))
sys.path.insert(0, directory + '/client-source')
from nyx_sentinel.review_client import ReviewEndpoint
from nyx_sentinel.native_lab_client import NativeLabSession
with NativeLabSession(ReviewEndpoint(directory, 0, 65534, digest),
                      prefix_count=int(count), lease_seconds=int(lease)) as session:
    assert session.state == 'READY_FOR_REVIEW'
    session.activate()
    assert session.state == 'ACTIVE_REPORTED'
    print('CLIENT_ACTIVE_REPORTED', flush=True)
    assert sys.stdin.readline() == 'cancel\n'
    session.cancel()
    assert session.state == 'CANCELLED'
    print('CLIENT_CANCELLED', flush=True)
'''


APP_DESKTOP_CLIENT = r'''
import os, sys, time, tkinter as tk
from pathlib import Path
from unittest.mock import patch
directory, digest, count, lease, mode = sys.argv[1:]
assert mode in ('cancel', 'expiry')
assert os.geteuid() == 65534 and os.getegid() == 65534
with open('/proc/self/status') as f:
    caps = dict(line.split(':', 1) for line in f if line.startswith(('CapEff:', 'CapPrm:')))
assert all(int(caps[k], 16) == 0 for k in ('CapEff', 'CapPrm'))
sys.path.insert(0, directory + '/client-source')
from nyx_sentinel.gui import Dashboard
from nyx_sentinel.native_desktop import NativeDesktopApproval
approved = NativeDesktopApproval.load(directory=directory, client_gid=65534,
                                      digest=digest, plan_path=Path(directory) / 'desktop-plan.json')
assert (approved.count, approved.lease_seconds) == (int(count), int(lease))
root = tk.Tk()
window = Dashboard(root, native_lab=approved)
assert window.page == 'native'
assert window.native_stop_button['state'] == 'disabled'

def wait_for(state, text, timeout=16):
    deadline = time.monotonic() + timeout
    while window.native_trial.state != state:
        root.update()
        if window.native_trial.state in ('UNCONFIRMED', 'NOT_APPLIED') or time.monotonic() > deadline:
            raise RuntimeError(window.native_status.get())
        time.sleep(0.02)
    assert window.native_status.get().startswith(text)

with patch('nyx_sentinel.gui.messagebox.askyesno', return_value=False):
    window.native_apply_button.invoke()
    assert window.native_trial.state == 'READY'
with patch('nyx_sentinel.gui.messagebox.askyesno', return_value=True):
    window.native_apply_button.invoke()
    wait_for('ACTIVE', 'Active.')
print('CLIENT_ACTIVE_REPORTED', flush=True)
if mode == 'cancel':
    assert sys.stdin.readline() == 'cancel\n'
    window.native_stop_button.invoke()
wait_for('OFF_CONFIRMED', 'Off.', int(lease) + 10 if mode == 'expiry' else 16)
assert window.native_apply_button['state'] == 'disabled'
window.exit()
print('CLIENT_CANCELLED' if mode == 'cancel' else 'CLIENT_EXPIRY_CLEANUP_CONFIRMED', flush=True)
'''

def ready_line(child, seconds=5):
    # No buffered reads: preserve exactly the first complete marker and ensure
    # a later communicate() consumes only the final receiver result.
    deadline = time.monotonic() + seconds
    data = bytearray()
    while not data.endswith(b'\n') and len(data) < 128:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([child.stdout], [], [], remaining)[0]:
            raise RuntimeError('UDP receiver readiness timeout')
        chunk = os.read(child.stdout.fileno(), 1)
        if not chunk:
            raise RuntimeError('UDP receiver closed before readiness')
        data.extend(chunk)
    match = re.fullmatch(rb'READY ([1-9][0-9]{0,4})\n', data)
    if not match or not 1 <= int(match[1]) <= 65535:
        raise RuntimeError('invalid UDP receiver port')
    return int(match[1])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--isolated-lab', action='store_true', required=True)
    modes = p.add_mutually_exclusive_group()
    modes.add_argument('--authenticated', action='store_true', help='exercise real separate-UID authenticated native worker in the same isolated topology')
    modes.add_argument('--desktop-authenticated', action='store_true', help='exercise real Tk controls and packet/rollback evidence in the isolated lab')
    modes.add_argument('--baseline-only', action='store_true', help='prove isolated TCP/UDP connectivity only; never invoke nft')
    modes.add_argument('--crash-lease', choices=('in', 'out'),
                       help='kill one real trial worker and measure timed-entry restoration; retain table until private namespace teardown')
    p.add_argument('--country-scale-ru', type=Path, help='local public RU provider JSON, no fetch inside lab; authenticated mode only')
    args = p.parse_args()
    args.authenticated = args.authenticated or args.desktop_authenticated
    if args.country_scale_ru is not None and not args.authenticated:
        p.error('country scale requires authenticated mode')
    if os.geteuid() != 0:
        raise RuntimeError('authorized root lab required')
    ip = system_binary('ip')
    nft = None if args.baseline_only else system_binary('nft')
    if args.baseline_only:
        # Connectivity-only admission: start in an empty network namespace.
        # The launcher separately verifies new network/mount namespaces.
        links = json.loads(subprocess.run([ip, '-j', 'link', 'show'], capture_output=True,
                                          check=True, text=True, timeout=5).stdout)
        if len(links) != 1 or links[0].get('ifname') != 'lo':
            raise RuntimeError('baseline requires a new namespace with loopback only')
        for family in ('-4', '-6'):
            routes = json.loads(subprocess.run([ip, '-j', family, 'route', 'show', 'table', 'all'],
                                               capture_output=True, check=True, text=True, timeout=5).stdout)
            if any(r.get('dst') in ('default', '0.0.0.0/0', '::/0') for r in routes):
                raise RuntimeError('baseline refuses default routes')
    # Real public provider addresses are used only inside this disconnected
    # topology. Select three hosts in one subnet, explicitly exempt A and C.
    # No protected range, broad-prefix or backend limit is changed.
    global A4, B4, C4, A6, B6, C6
    scale_raw = None
    if args.country_scale_ru is not None:
        from native.linux.lab_trial import verify_isolation
        verify_isolation()
        with args.country_scale_ru.open('rb') as stream:
            scale_raw = stream.read(MAX_DOWNLOAD_BYTES + 1)
        scale_feed = parse_country(scale_raw, 'RU')
        def hosts(prefixes, floor):
            for prefix in prefixes:
                network = ip_network(prefix, strict=True)
                if network.prefixlen <= floor:
                    return tuple(str(network.network_address + i) for i in (1, 2, 3))
            raise RuntimeError('provider lacks a suitable isolated test subnet')
        A4, B4, C4 = hosts(scale_feed.ipv4, 29)
        A6, B6, C6 = hosts(scale_feed.ipv6, 64)
        print(json.dumps({'country_scale_source': 'RU', 'source_sha256': scale_feed.digest,
                          'cached_ipv4': len(scale_feed.ipv4), 'cached_ipv6': len(scale_feed.ipv6),
                          'scope': 'disconnected lab only'}), flush=True)
    token = secrets.token_hex(5)
    a, b = 'nyx-a-' + token, 'nyx-b-' + token
    va, vb = 'na' + token, 'nb' + token
    children, namespaces, service_dirs = [], [], []
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    results = []
    def run(*parts, timeout=10):
        return subprocess.run([ip, *parts], check=True, capture_output=True, text=True, timeout=timeout, env=env)
    def spawn(ns, *cmd):
        child = subprocess.Popen([ip, 'netns', 'exec', ns, *cmd], text=True, env=env,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        children.append(child)
        return child
    def auth_client(directory, plan, mode, uid=65534):
        desktop = args.desktop_authenticated and mode in ('cancel', 'expiry')
        source = APP_DESKTOP_CLIENT if desktop else APP_AUTH_CLIENT if mode == 'cancel' else AUTH_CLIENT
        command = [sys.executable, '-I', '-B', '-u', '-c', source, str(directory),
                   plan.digest, str(plan.prefix_count), str(plan.lease_seconds)]
        if desktop:
            command = ['/usr/bin/xvfb-run', '-a', *command, mode]
            readable = directory / 'desktop-plan.json'
            readable.write_bytes(encode_plan(plan))
            readable.chmod(0o644)
        if mode == 'cancel' or desktop:
            # Root-owned read-only source beneath the protected lab directory;
            # never depend on the runner home directory being accessible.
            target = directory / 'client-source' / 'nyx_sentinel'
            shutil.copytree(ROOT / 'nyx_sentinel', target,
                            ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
            for item in (target.parent, target, *target.rglob('*')):
                item.chmod(0o755 if item.is_dir() else 0o644)
        else:
            command.append(mode)
        child = subprocess.Popen(
            command,
            cwd='/', env={'PATH': '/usr/bin:/usr/sbin', 'LC_ALL': 'C'},
            user=uid, group=65534, extra_groups=(), stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        children.append(child)
        return child

    def read_kernel_inventory(ns):
        # Independent direct kernel read, no nft subprocess or shared JSON parser.
        result = run('netns', 'exec', ns, sys.executable, '-m',
                     'native.linux.kernel_table_inventory', '--read-only-lab')
        if result.stderr:
            raise RuntimeError('kernel inventory stderr')
        payload = json.loads(result.stdout)
        if set(payload) != {'status', 'tables'} or payload['status'] != 'READ_ONLY_TABLE_INVENTORY':
            raise RuntimeError('unexpected kernel inventory result')
        return tuple(TableIdentity(**t) for t in payload['tables'])
    def probe(ns, addr, port, expected, name):
        # The peer also owns an unlisted control alias. Never let the kernel
        # choose that alias for a listed TCP trial, particularly on IPv6.
        src = (A6 if ':' in addr else A4) if ns == a else (B6 if ':' in addr else B4)
        result = subprocess.run([ip, 'netns', 'exec', ns, sys.executable, '-c', CLIENT, addr, str(port), src],
                                capture_output=True, text=True, timeout=5, env=env)
        success = result.returncode == 0
        if expected != success or (not expected and 'TimeoutError' not in result.stderr):
            raise RuntimeError(f'{name}: expected {expected}, got {result.returncode}: {result.stderr}')
        results.append({'test': name, 'result': 'PASS'})
        print(name, 'PASS', flush=True)
    def udp_probe(src_ns, src, dst_ns, dst, expected, name):
        nonce = secrets.token_hex(16)
        receiver = spawn(dst_ns, sys.executable, '-u', '-c', UDP_RECEIVER, dst, src, nonce)
        try:
            port = ready_line(receiver)
            sent = subprocess.run([ip, 'netns', 'exec', src_ns, sys.executable, '-c', UDP_SENDER,
                                   src, dst, str(port), nonce], capture_output=True, text=True, timeout=5, env=env)
            local_denial = (not expected and src_ns == a and
                            (sent.returncode, sent.stdout, sent.stderr) == (7, 'SEND_EPERM\n', ''))
            if not local_denial and (sent.returncode or sent.stdout or sent.stderr):
                raise RuntimeError(f'{name}: sender not confirmed: {sent.stderr}')
            output, error = receiver.communicate(timeout=6)
            wanted = (0, f'RECEIVED {nonce}\n') if expected else (3, 'TIMEOUT\n')
            if error or (receiver.returncode, output) != wanted:
                raise RuntimeError(f'{name}: unexpected UDP result: {receiver.returncode}, {output!r}, {error!r}')
            results.append({'test': name, 'result': 'PASS', 'delivery': 'received' if expected else 'not received'})
            print(name, 'PASS', flush=True)
        finally:
            if receiver.poll() is None:
                receiver.kill(); receiver.communicate(timeout=5)

    def udp_matrix(label, blocked_direction=None):
        for family, local, listed, control in ((4, A4, B4, C4), (6, A6, B6, C6)):
            for direction, src_ns, src, dst_ns, dst in (
                ('out', a, local, b, listed), ('in', b, listed, a, local),
            ):
                udp_probe(src_ns, src, dst_ns, dst, direction != blocked_direction,
                          f'{label}-udp-listed-{direction}-v{family}')
            # Unlisted peer aliases in the same private namespace test that
            # a drop rule did not indiscriminately disable the entire link.
            udp_probe(a, local, b, control, True, f'{label}-udp-control-out-v{family}')
            udp_probe(b, control, a, local, True, f'{label}-udp-control-in-v{family}')

    try:
        for ns in (a, b):
            run('netns', 'add', ns)
            namespaces.append(ns)
        # Create both ends entirely inside A; move only the second into B.
        run('-n', a, 'link', 'add', va, 'type', 'veth', 'peer', 'name', vb)
        run('-n', a, 'link', 'set', vb, 'netns', b)
        for ns, dev, v4, v6 in ((a, va, A4, A6), (b, vb, B4, B6)):
            run('-n', ns, 'link', 'set', 'lo', 'up')
            # The topology is wholly static. Prevent delayed automatic IPv6
            # link-local DAD/route notifications from racing the active lease.
            # Keep link-local IPv6/ND available using explicit distinct nodad
            # addresses, configured before either test link is brought up.
            run('-n', ns, 'link', 'set', 'dev', dev, 'addrgenmode', 'none')
            link_local = 'fe80::1' if ns == a else 'fe80::2'
            run('-n', ns, '-6', 'addr', 'add', link_local + '/64', 'dev', dev, 'nodad')
            run('-n', ns, 'addr', 'add', v4 + '/29', 'dev', dev)
            run('-n', ns, '-6', 'addr', 'add', v6 + '/64', 'dev', dev, 'nodad')
            run('-n', ns, 'link', 'set', dev, 'up')
            for family in ('-4', '-6'):
                routes = json.loads(run('-n', ns, '-j', family, 'route', 'show', 'table', 'all').stdout)
                if any(route.get('dst') in ('default', '0.0.0.0/0', '::/0') for route in routes):
                    raise RuntimeError('unexpected default route in test namespace')
        # Add unlisted control addresses on the same isolated peer interface.
        run('-n', b, 'addr', 'add', C4 + '/29', 'dev', vb)
        run('-n', b, '-6', 'addr', 'add', C6 + '/64', 'dev', vb, 'nodad')
        # Verify the explicit addresses actually installed, with no pending
        # DAD or extra autogenerated addresses. Do not ignore later netlink
        # events: the authenticated service must still settle on any event.
        for ns, dev, expected in ((a, va, {A6, 'fe80::1'}),
                                  (b, vb, {B6, C6, 'fe80::2'})):
            interfaces = json.loads(run('-n', ns, '-j', '-6', 'addr', 'show', 'dev', dev).stdout)
            addresses = [addr for iface in interfaces for addr in iface.get('addr_info', [])
                         if addr.get('family') == 'inet6']
            if ({addr.get('local') for addr in addresses} != expected
                    or any(addr.get('tentative') or addr.get('dadfailed') for addr in addresses)):
                raise RuntimeError('static IPv6 lab inventory not ready')
        # Hold one listener per family on each end. Baseline probes also prove
        # readiness; no read on a pipe can hang this harness indefinitely.
        for ns, addr in ((a, A4), (a, A6), (b, B4), (b, B6)):
            spawn(ns, sys.executable, '-u', '-c', SERVER, addr, '38453')
        time.sleep(1)
        for ns, addr, tag in ((a, B4, 'out-v4'), (a, B6, 'out-v6'), (b, A4, 'in-v4'), (b, A6, 'in-v6')):
            probe(ns, addr, 38453, True, 'baseline-' + tag)
        udp_matrix('baseline')
        with tempfile.TemporaryDirectory(prefix='nyx-traffic-') as d:
            trials = (() if args.baseline_only else
                      ((args.crash_lease, None),) if args.crash_lease else
                      (('in', 'cancel'), ('out', 'cancel')) if args.desktop_authenticated and scale_raw is not None else
                      (('in', 'cancel'), ('out', 'cancel'), ('in', 'expiry')) if args.desktop_authenticated else
                      (('in', 'cancel'), ('out', 'disconnect')) if scale_raw is not None else
                      (('in', 'cancel'), ('out', 'disconnect'), ('in', 'signal'),
                       ('out', 'supervisor-kill'), ('in', 'expiry'),
                       ('out', 'network-change')) if args.authenticated else
                      (('in', None), ('out', None)))
            for direction, client_mode in trials:
                label = direction + '-' + client_mode if client_mode in ('signal', 'supervisor-kill', 'expiry', 'network-change') else direction
                if read_kernel_inventory(a):
                    raise RuntimeError('fresh trial namespace must have empty kernel table inventory')
                plan = build_plan(parse_list(f'{B4}\n{B6}'.encode()), essential=[A4, A6],
                                  directions=[direction], lease_seconds=40 if client_mode == 'expiry' else 60)
                if args.authenticated and client_mode in ('cancel', 'disconnect'):
                    # Exercise actual staged-country compilation through the
                    # authenticated worker, not a second simulated policy.
                    # Public or synthetic fixture addresses are never routed
                    # outside the original disconnected namespaces.
                    store = CountryStore(Path(d) / 'country-fixture')
                    fixture = {
                        'country': 'Synthetic lab fixture (not geographic data)',
                        'countryCode': 'US',
                        'prefixes': {'ipv4': [x + '/32' for x in (A4, B4, C4)],
                                     'ipv6': [x + '/128' for x in (A6, B6, C6)]},
                    }
                    code = 'RU' if scale_raw is not None else 'US'
                    feed = store.put(code, scale_raw if scale_raw is not None else json.dumps(fixture).encode('utf-8'))
                    store.set_staged([code])
                    compiled = store.compile_staged(
                        essential=(A4, A6), exceptions=(C4, C6),
                        directions=(direction,), lease_seconds=plan.lease_seconds)
                    if compiled.sources != ((code, feed.digest),):
                        raise RuntimeError('staged country provenance mismatch')
                    if scale_raw is None:
                        if compiled.plan.ipv4 != plan.ipv4 or compiled.plan.ipv6 != plan.ipv6:
                            raise RuntimeError('staged country policy does not preserve exact lab block and exceptions')
                    else:
                        from ipaddress import ip_address
                        from nyx_sentinel.enforcement import MAX_WINDOWS_FILTERS
                        def includes(address, prefixes):
                            return any(ip_address(address) in ip_network(p) for p in prefixes)
                        for local, listed, control, prefixes in ((A4, B4, C4, compiled.plan.ipv4),
                                                                  (A6, B6, C6, compiled.plan.ipv6)):
                            if not includes(listed, prefixes) or includes(local, prefixes) or includes(control, prefixes):
                                raise RuntimeError('country scale test addresses are not exactly classified')
                        if compiled.plan.prefix_count <= MAX_WINDOWS_FILTERS:
                            raise RuntimeError('provider plan is not a large-list capacity trial')
                        print(json.dumps({'country_scale_plan': code, 'direction': direction,
                                          'source_sha256': feed.digest, 'plan_sha256': compiled.plan.digest,
                                          'ipv4': len(compiled.plan.ipv4), 'ipv6': len(compiled.plan.ipv6)}), flush=True)
                    plan = compiled.plan
                path = Path(d) / f'{direction}.json'
                path.write_bytes(encode_plan(plan))
                launch_time = time.monotonic()
                client = None
                if args.authenticated:
                    directory = Path(tempfile.mkdtemp(prefix='nyx-auth-', dir='/run'))
                    service_dirs.append(directory)
                    os.chown(directory, 0, 65534)
                    directory.chmod(0o750)
                    approved = directory / 'approved-plan.json'
                    approved.write_bytes(encode_plan(plan))
                    approved.chmod(0o600)
                    trial = spawn(a, sys.executable, '-u', '-m', 'native.linux.authenticated_trial',
                                  '--isolated-lab', '--directory', str(directory),
                                  '--approve-digest', plan.digest, '--client-uid', '65534',
                                  '--client-gid', '65534')
                    if bounded_line(trial.stdout) != b'AUTH_NATIVE_READY\n':
                        raise RuntimeError('authenticated native service readiness missing')
                    for mode, uid, marker in (
                        ('wrong-uid', 65533, 'CLIENT_WRONG_UID_REFUSED\n'),
                        ('wrong-digest', 65534, 'CLIENT_ACTIVATION_REFUSED\n'),
                        ('wrong-challenge', 65534, 'CLIENT_ACTIVATION_REFUSED\n'),
                    ):
                        denied = auth_client(directory, plan, mode, uid)
                        out, err = denied.communicate(timeout=5)
                        if denied.returncode or err or out != marker or read_kernel_inventory(a):
                            raise RuntimeError(f'{direction}-{mode}: native refusal unconfirmed: {out} {err}')
                        results.append({'test': f'{label}-auth-{mode}', 'result': 'PASS'})
                        print(f'{label}-auth-{mode} PASS', flush=True)
                    raw_signal = client_mode in ('supervisor-kill', 'expiry', 'network-change')
                    desktop_expiry = args.desktop_authenticated and client_mode == 'expiry'
                    client = auth_client(directory, plan, 'signal' if raw_signal and not desktop_expiry else client_mode)
                else:
                    trial = spawn(a, sys.executable, '-u', str(ROOT / 'native/linux/lab_trial.py'), str(path),
                                  '--approve-digest', plan.digest, '--isolated-lab')
                # Require the runner's exact new identity, then independently
                # confirm it with nft before traffic. A pre-existing prefix
                # match is not readiness. Read a bounded single ready line.
                deadline = time.monotonic() + 12
                ready = bytearray()
                while b'\n' not in ready and len(ready) < 4096:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not select.select([trial.stdout], [], [], remaining)[0]:
                        raise RuntimeError('trial readiness deadline exceeded')
                    chunk = os.read(trial.stdout.fileno(), 4096 - len(ready))
                    if not chunk:
                        raise RuntimeError('trial closed stdout before readiness')
                    ready.extend(chunk)
                match = re.fullmatch(rb'TRIAL_TABLE_COMMITTED (nyx_sentinel_[a-f0-9]{16}); handle ([1-9][0-9]{0,19}); packet proof still required\n', ready)
                if not match or trial.poll() is not None:
                    raise RuntimeError('trial readiness identity missing or malformed')
                ready_time = time.monotonic()
                name, handle = match[1].decode('ascii'), int(match[2])
                tables = parse_table_inventory(run('netns', 'exec', a, nft, '-j', '-a', 'list', 'tables').stdout)
                identity = find_trial(tables, name)
                if identity is None or identity.handle != handle:
                    raise RuntimeError('independent trial identity check failed')
                if read_kernel_inventory(a) != (identity,):
                    raise RuntimeError('direct kernel table identity disagrees with nft inventory')
                def read_nft(args):
                    return subprocess.run([ip, 'netns', 'exec', a, nft, *args],
                                          capture_output=True, text=True, timeout=5, env=env)
                # Corroborate the directional UDP results before any TCP
                # trials can increment the same aggregate counters. The lab
                # is disconnected and carries only controlled synthetic flows.
                if client is not None:
                    if bounded_line(client.stdout) != b'CLIENT_ACTIVE_REPORTED\n':
                        raise RuntimeError('unprivileged authenticated activation not confirmed')
                    results.append({'test': f'{label}-auth-active', 'result': 'PASS'})
                    print(f'{label}-auth-active PASS', flush=True)
                    if client_mode == 'cancel':
                        results.append({'test': 'application-client-authenticated-activation', 'result': 'PASS'})
                before = read_snapshot(read_nft, identity, direction, (4, 6))
                try:
                    udp_matrix(label, blocked_direction=direction)
                except RuntimeError:
                    # Preserve the packet failure while distinguishing a
                    # vanished generation from a still-installed filter error.
                    print('UDP_FAILURE_DIAGNOSTIC ' + json.dumps({
                        'service_exit': trial.poll(),
                        'owned_table_present': read_kernel_inventory(a) == (identity,),
                    }), flush=True)
                    raise
                after = read_snapshot(read_nft, identity, direction, (4, 6))
                for family, packets, octets in counter_delta(before, after):
                    if packets <= 0 or octets <= 0:
                        raise RuntimeError(f'{direction} IPv{family}: no corroborating UDP drop counter increase')
                    results.append({'test': f'{label}-ipv{family}-udp-drop-counter', 'result': 'PASS',
                                    'packets_delta': packets, 'bytes_delta': octets})
                for ns, addr, tag in ((a, B4, 'out-v4'), (a, B6, 'out-v6'), (b, A4, 'in-v4'), (b, A6, 'in-v6')):
                    # A TCP handshake is bidirectional: a direction-wide drop
                    # can stop either initiating direction. Do not falsely
                    # claim packet direction isolation from TCP alone.
                    probe(ns, addr, 38453, False, label + '-tcp-' + tag)
                if args.crash_lease:
                    # No cleanup signal, no deletion/retry, and no new trial in
                    # this namespace. The supervisor retains the namespace and
                    # live peer/listener processes throughout the experiment.
                    if trial.poll() is not None or time.monotonic() >= launch_time + plan.lease_seconds - 15:
                        raise RuntimeError('insufficient confirmed pre-expiry time for crash experiment')
                    trial.kill()
                    out, err = trial.communicate(timeout=5)
                    if trial.returncode != -signal.SIGKILL or out or err:
                        raise RuntimeError('worker SIGKILL/reap not confirmed')
                    if read_kernel_inventory(a) != (identity,):
                        raise RuntimeError('expected retained trial table after hard kill not confirmed')
                    killed = read_snapshot(read_nft, identity, direction, (4, 6))
                    udp_matrix('crashed-before-expiry', blocked_direction=direction)
                    still_blocked = read_snapshot(read_nft, identity, direction, (4, 6))
                    if time.monotonic() >= launch_time + plan.lease_seconds:
                        raise RuntimeError('crash packet evidence outside conservative pre-expiry window')
                    for family, packets, octets in counter_delta(killed, still_blocked):
                        if packets <= 0 or octets <= 0:
                            raise RuntimeError(f'IPv{family}: no corroborating post-kill drops')
                        results.append({'test': f'crashed-ipv{family}-drop-counter', 'result': 'PASS',
                                        'packets_delta': packets, 'bytes_delta': octets})
                    # Commit preceded ready receipt. Waiting until ready+lease
                    # plus bounded grace is conservative; not a precise expiry
                    # latency measurement. Never remove rules to induce success.
                    wait_until = ready_time + plan.lease_seconds + 5
                    time.sleep(max(0, wait_until - time.monotonic()))
                    if read_kernel_inventory(a) != (identity,):
                        raise RuntimeError('retained table identity changed before lease restoration')
                    expired_before = read_snapshot(read_nft, identity, direction, (4, 6))
                    for ns, addr, tag in ((a, B4, 'out-v4'), (a, B6, 'out-v6'), (b, A4, 'in-v4'), (b, A6, 'in-v6')):
                        probe(ns, addr, 38453, True, 'crashed-after-expiry-' + tag)
                    udp_matrix('crashed-after-expiry')
                    expired_after = read_snapshot(read_nft, identity, direction, (4, 6))
                    if any(packets or octets for _, packets, octets in counter_delta(expired_before, expired_after)):
                        raise RuntimeError('drop counters changed during restored packet matrix')
                    if read_kernel_inventory(a) != (identity,):
                        raise RuntimeError('retained table identity changed after lease restoration')
                    results.append({'test': 'crash-lease-restored-with-table-retained', 'result': 'PASS',
                                    'table': identity.name, 'handle': identity.handle,
                                    'worker_exit': trial.returncode, 'lease_seconds': plan.lease_seconds,
                                    'table_removed': False})
                    print('CRASH_LEASE_RESTORED_TABLE_RETAINED; private namespace teardown only', flush=True)
                    continue
                if client is not None:
                    if client_mode == 'supervisor-kill':
                        # Kill only the authenticated service, not its worker.
                        # No direct cleanup command or lease-expiry wait is allowed.
                        if client.poll() is not None or trial.poll() is not None:
                            raise RuntimeError('supervisor/client not live before hard kill')
                        if time.monotonic() >= launch_time + plan.lease_seconds - 15:
                            raise RuntimeError('insufficient pre-expiry time for supervisor crash')
                        child_ids = (Path('/proc') / str(trial.pid) / 'task' / str(trial.pid) / 'children').read_text().split()
                        if len(child_ids) != 1:
                            raise RuntimeError('single live native worker not identified')
                        worker_pid = int(child_ids[0])
                        worker_stat = Path('/proc') / str(worker_pid) / 'stat'
                        start = worker_stat.read_text().rsplit(')', 1)[1].split()[19]
                        trial.kill()
                        out, err = trial.communicate(timeout=5)
                        if trial.returncode != -signal.SIGKILL or out or err:
                            raise RuntimeError('supervisor SIGKILL/reap not confirmed')
                        deadline = time.monotonic() + 8
                        while True:
                            try:
                                fields = worker_stat.read_text().rsplit(')', 1)[1].split()
                                settled = fields[19] != start or fields[0] == 'Z'
                            except FileNotFoundError:
                                settled = True
                            if settled and not read_kernel_inventory(a):
                                break
                            if time.monotonic() >= deadline:
                                raise RuntimeError('orphan worker or table did not settle before deadline')
                            time.sleep(0.1)
                        if time.monotonic() >= launch_time + plan.lease_seconds:
                            raise RuntimeError('supervisor crash cleanup did not precede lease expiry')
                        if client.poll() is not None:
                            raise RuntimeError('client did not remain present during supervisor crash')
                        client_out, client_err = client.communicate(input='signal\n', timeout=5)
                        if client.returncode or client_err or client_out != 'CLIENT_SERVICE_STOPPED\n':
                            raise RuntimeError('client did not observe supervisor crash')
                        results.append({'test': label + '-worker-settled-table-absent-before-lease', 'result': 'PASS'})
                        print(label + '-worker-settled-table-absent-before-lease PASS', flush=True)
                    elif client_mode == 'expiry':
                        # Neither signal the supervisor nor let the connected
                        # client request cancellation. Require the real worker
                        # to expire, settle and close the authenticated channel
                        # at the approved lease, not the old 30-second
                        # admission budget.
                        if client.poll() is not None or trial.poll() is not None:
                            raise RuntimeError('client/service not live before natural expiry')
                        if time.monotonic() >= launch_time + plan.lease_seconds:
                            raise RuntimeError('packet evidence did not precede natural expiry')
                        # Require enforcement to remain present past the old
                        # connection limit, without any renewal or peer traffic.
                        until = ready_time + 31
                        time.sleep(max(0, until - time.monotonic()))
                        if client.poll() is not None or trial.poll() is not None or read_kernel_inventory(a) != (identity,):
                            raise RuntimeError('approved lease terminated at admission deadline')
                        marker = label + '-active-past-admission-deadline'
                        results.append({'test': marker, 'result': 'PASS'})
                        print(marker, 'PASS', flush=True)
                        out, err = trial.communicate(timeout=max(0.1, ready_time + 45 - time.monotonic()))
                        if time.monotonic() < launch_time + plan.lease_seconds:
                            raise RuntimeError('native service closed before approved lease elapsed')
                        if ((not desktop_expiry and client.poll() is not None) or trial.returncode or err
                                or out != 'AUTH_NATIVE_CLEANUP_CONFIRMED; independent traffic proof required\n'):
                            raise RuntimeError('natural expiry cleanup not confirmed: ' + out + err)
                        client_out, client_err = client.communicate(input=None if desktop_expiry else 'signal\n', timeout=5)
                        expected_terminal = ('CLIENT_EXPIRY_CLEANUP_CONFIRMED\n' if desktop_expiry
                                             else 'CLIENT_SERVICE_STOPPED\n')
                        if client.returncode or client_err or client_out != expected_terminal:
                            raise RuntimeError('client did not observe natural expiry closure')
                        results.append({'test': label + '-idle-client-closed-at-approved-lease', 'result': 'PASS'})
                        print(label + '-idle-client-closed-at-approved-lease PASS', flush=True)
                    elif client_mode == 'network-change':
                        # Trigger a real route-netlink address notification only
                        # inside the already disconnected lab namespace. No default
                        # route, direct firewall command, signal or client cancel.
                        if client.poll() is not None or trial.poll() is not None:
                            raise RuntimeError('client/service not live before network change')
                        if time.monotonic() >= launch_time + plan.lease_seconds - 15:
                            raise RuntimeError('insufficient pre-expiry time for invalidation')
                        run('-n', a, 'addr', 'add', '192.0.2.254/32', 'dev', 'lo')
                        out, err = trial.communicate(timeout=8)
                        if (time.monotonic() >= launch_time + plan.lease_seconds
                                or client.poll() is not None or trial.returncode or err
                                or out != 'AUTH_NATIVE_CLEANUP_CONFIRMED; independent traffic proof required\n'):
                            raise RuntimeError('network invalidation did not settle before lease expiry: ' + out + err)
                        client_out, client_err = client.communicate(input='signal\n', timeout=5)
                        if client.returncode or client_err or client_out != 'CLIENT_SERVICE_STOPPED\n':
                            raise RuntimeError('client did not observe network invalidation closure')
                        run('-n', a, 'addr', 'del', '192.0.2.254/32', 'dev', 'lo')
                    elif client_mode == 'signal':
                        # Keep the authenticated client connected and idle. The
                        # service must clean up on SIGTERM, not on peer close.
                        if client.poll() is not None:
                            raise RuntimeError('client exited before service shutdown')
                        trial.send_signal(signal.SIGTERM)
                        out, err = trial.communicate(timeout=8)
                        if client.poll() is not None:
                            raise RuntimeError('client did not remain present during shutdown')
                        if trial.returncode or err or out != 'AUTH_NATIVE_CLEANUP_CONFIRMED; independent traffic proof required\n':
                            raise RuntimeError('signal-triggered cleanup not confirmed: ' + out + err)
                        client_out, client_err = client.communicate(input='signal\n', timeout=5)
                        if client.returncode or client_err or client_out != 'CLIENT_SERVICE_STOPPED\n':
                            raise RuntimeError('client did not observe service shutdown')
                    else:
                        out, err = client.communicate(input=client_mode + '\n', timeout=18)
                        marker = 'CLIENT_CANCELLED\n' if client_mode == 'cancel' else 'CLIENT_DISCONNECTED\n'
                        if client.returncode or err or out != marker:
                            raise RuntimeError('authenticated client completion unconfirmed: ' + out + err)
                        out, err = trial.communicate(timeout=18)
                    expected_cleanup = 'AUTH_NATIVE_CLEANUP_CONFIRMED; independent traffic proof required\n'
                else:
                    trial.send_signal(signal.SIGTERM)
                    out, err = trial.communicate(timeout=15)
                    expected_cleanup = 'TRIAL_TABLE_REMOVED; verify actual connectivity separately\n'
                if client_mode != 'supervisor-kill' and (trial.returncode or err or out != expected_cleanup):
                    raise RuntimeError('cleanup not confirmed: ' + out + err)
                inventory = read_nft(['-j', '-a', 'list', 'tables'])
                if inventory.returncode or inventory.stderr or not verify_absent(parse_table_inventory(inventory.stdout), identity):
                    raise RuntimeError('independent post-cleanup table absence not confirmed')
                if read_kernel_inventory(a):
                    raise RuntimeError('direct kernel inventory not empty after cleanup')
                for ns, addr, tag in ((a, B4, 'out-v4'), (a, B6, 'out-v6'), (b, A4, 'in-v4'), (b, A6, 'in-v6')):
                    probe(ns, addr, 38453, True, label + '-rollback-' + tag)
                udp_matrix(label + '-rollback')
                if client is not None:
                    if client_mode == 'supervisor-kill':
                        # SIGKILL cannot unlink the service socket. Keep the stale
                        # socket in the private directory until lab teardown.
                        if not (directory / 'review.sock').is_socket():
                            raise RuntimeError('expected retained socket after hard kill missing')
                    elif (directory / 'review.sock').exists():
                        raise RuntimeError('authenticated socket cleanup unconfirmed')
                    results.append({'test': f'{label}-auth-{client_mode}-cleanup', 'result': 'PASS'})
                    print(f'{label}-auth-{client_mode}-cleanup PASS', flush=True)
                    if client_mode == 'cancel':
                        results.append({'test': 'application-client-cancel-and-independent-cleanup', 'result': 'PASS'})
                    if args.authenticated and client_mode in ('cancel', 'disconnect'):
                        # Reached only after listed packet denial, allowed
                        # exception traffic, counters and independent rollback.
                        marker = label + ('-real-ru-scale-native-packets-exceptions-cleanup' if scale_raw is not None else '-staged-country-native-packets-exceptions-cleanup')
                        results.append({'test': marker, 'result': 'PASS'})
                        print(marker, 'PASS', flush=True)
    finally:
        for child in reversed(children):
            if child.poll() is None:
                child.terminate()
                try: child.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill(); child.communicate(timeout=5)
        for directory in service_dirs:
            diagnostic = directory / 'network-invalidation.json'
            if diagnostic.is_file():
                # Only reason/type metadata, never raw packets or addresses.
                with diagnostic.open('r', encoding='ascii') as stream:
                    print('NETWORK_INVALIDATION_DIAGNOSTIC ' + stream.read(1024), flush=True)
            shutil.rmtree(directory)
        cleanup_failures = []
        for ns in reversed(namespaces):
            try: run('netns', 'delete', ns)
            except subprocess.SubprocessError: cleanup_failures.append(ns)
        if cleanup_failures:
            raise RuntimeError('namespace cleanup unconfirmed: ' + ', '.join(cleanup_failures))
    print(json.dumps({'status': 'BASELINE_ONLY_PASS' if args.baseline_only else
                                 'ENGINEERING_CRASH_LEASE_PASS' if args.crash_lease else
                                 'ENGINEERING_DESKTOP_RU_SCALE_PASS' if args.desktop_authenticated and scale_raw is not None else
                                 'ENGINEERING_DESKTOP_AUTH_PASS' if args.desktop_authenticated else
                                 'ENGINEERING_AUTH_RU_SCALE_PASS' if scale_raw is not None else
                                 'ENGINEERING_AUTH_NATIVE_PASS' if args.authenticated else 'ENGINEERING_TRAFFIC_PASS',
                      'checks': results,
                      'scope': ('isolated Linux TCP/UDP connectivity only; no nft or firewall enforcement'
                                if args.baseline_only else
                                'isolated hard-kill lease restoration with table retained until namespace teardown; no production cleanup/QA approval'
                                if args.crash_lease else
                                'isolated real authenticated worker, separate unprivileged UID, packet/counter/cleanup proof; no production/QA approval'
                                if args.authenticated else 'isolated Linux TCP/one-way UDP and independent drop counters; no production/QA approval')}, indent=2))
    return 0

if __name__ == '__main__':
    try: raise SystemExit(main())
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        print(f'LAB_STOP: {exc}', file=sys.stderr)
        raise SystemExit(2)
