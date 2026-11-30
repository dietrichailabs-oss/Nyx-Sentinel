"""Actual kernel endpoint review in a disposable network namespace, no firewall."""
import argparse
import json
from ipaddress import ip_address
import os
from pathlib import Path
import select
import subprocess
import sys
import time
import tempfile

from native.linux.endpoint_review import EndpointReview, ReviewError
from nyx_sentinel.enforcement import build_plan
from nyx_sentinel.ranges import RangeRecord
from nyx_sentinel.lab_control import encode_plan

ROOT = Path(__file__).resolve().parents[1]
GATEWAYS = {'192.0.3.2/32', '2001:db8:2::2/128'}
BASE = {'127.0.0.0/8', '::1/128', '192.0.2.0/24', '2001:db8:1::/64', *GATEWAYS}


def plan(essential):
    n = int(ip_address('8.8.8.8'))
    return build_plan([RangeRecord(n,n,4)], essential=essential)


def stopped(callback):
    try:
        callback()
    except ReviewError:
        return
    raise AssertionError('expected fail-closed review')


def observer(mode):
    status = dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
    for key in ('CapEff','CapPrm','CapBnd','CapAmb'):
        assert int(status[key].strip(),16) == 0, key
    assert status['NoNewPrivs'].strip() == '1'
    with EndpointReview() as snapshot:
        candidates = set(snapshot.candidates)
        assert BASE <= candidates, (BASE - candidates, candidates)
        approved = plan(candidates)
        report = snapshot.review(approved)
        assert report.status == 'OBSERVED_COVERAGE_ONLY' and not report.missing
        assert report.plan_digest == approved.digest and not report.activation_performed and not report.activation_authorized
        if mode == 'coverage':
            print('PASS native IPv4/IPv6 interface and on-link gateway inventory', flush=True)
            print('PASS complete observed coverage remains non-authorizing', flush=True)
            for gateway in sorted(GATEWAYS):
                incomplete = snapshot.review(plan(candidates - {gateway}))
                assert incomplete.status == 'MISSING_OBSERVED_ENDPOINTS' and gateway in incomplete.missing
                print('PASS missing gateway rejected: ' + ('IPv6' if ':' in gateway else 'IPv4'), flush=True)
            # Exercise the actual operator entry point with pinned plan bytes.
            with tempfile.TemporaryDirectory() as work:
                path = Path(work) / 'plan.json'
                def invoke(pinned, digest):
                    path.write_bytes(encode_plan(pinned))
                    return subprocess.run([sys.executable,'-m','native.linux.endpoint_review',str(path),'--expected-digest',digest],capture_output=True,text=True,cwd=ROOT,timeout=10)
                result = invoke(approved, approved.digest)
                assert result.returncode == 0 and not result.stderr, result
                parsed = json.loads(result.stdout)
                assert parsed['status'] == 'OBSERVED_COVERAGE_ONLY' and not parsed['activation_authorized']
                print('PASS native read-only CLI with matching digest',flush=True)
                incomplete_plan = plan(candidates-GATEWAYS)
                result = invoke(incomplete_plan,incomplete_plan.digest)
                assert result.returncode == 2 and GATEWAYS <= set(json.loads(result.stdout)['missing']), result
                print('PASS native CLI refuses incomplete explicit coverage',flush=True)
                result = invoke(approved,'0'*64)
                assert result.returncode == 2 and not result.stdout and 'digest does not match' in result.stderr, result
                print('PASS CLI digest mismatch stops before inventory',flush=True)
            snapshot.close()
            stopped(lambda: snapshot.review(approved))
            print('PASS closed snapshot cannot be reused', flush=True)
        else:
            print('READY',flush=True)
            assert sys.stdin.readline().strip() == 'CHECK'
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                try:
                    snapshot.review(approved)
                except ReviewError:
                    break
                time.sleep(0.03)
            else:
                raise AssertionError('native change did not invalidate review')
            stopped(lambda: snapshot.review(approved))
            print('PASS sticky invalidation after ' + mode, flush=True)
    if mode == 'new-address':
        with EndpointReview() as fresh:
            assert '198.51.100.9/32' in fresh.candidates
            report = fresh.review(approved)
            assert '198.51.100.9/32' in report.missing
            assert fresh.review(plan(fresh.candidates)).status == 'OBSERVED_COVERAGE_ONLY'
            print('PASS new native address needs updated explicit coverage', flush=True)


def parent(outer_net, outer_user):
    if outer_net == os.readlink('/proc/self/ns/net') or outer_user == os.readlink('/proc/self/ns/user'):
        raise RuntimeError('refusing ambient namespace')
    mapping = Path('/proc/self/uid_map').read_text().split()
    if len(mapping) != 3 or mapping[0] != '0' or mapping[2] != '1':
        raise RuntimeError('single-ID user namespace required')
    def ip(*args):
        return subprocess.check_output(['/usr/sbin/ip', *args], text=True, timeout=5)
    if {r['ifname'] for r in json.loads(ip('-j','link','show'))} != {'lo'}:
        raise RuntimeError('unexpected interfaces')
    for f in ('-4','-6'):
        if json.loads(ip('-j',f,'route','show','table','all')):
            raise RuntimeError('unexpected routes')
    ip('link','set','lo','up')
    ip('link','add','nyxv0','type','veth','peer','name','nyxv1')
    ip('link','set','nyxv0','up'); ip('link','set','nyxv1','up')
    ip('-4','addr','add','192.0.2.1/24','dev','nyxv0')
    ip('-6','addr','add','2001:db8:1::1/64','dev','nyxv0','nodad')
    ip('-4','route','add','198.51.100.0/24','via','192.0.3.2','dev','nyxv0','onlink')
    ip('-6','route','add','2001:db8:3::/64','via','2001:db8:2::2','dev','nyxv0','onlink')
    time.sleep(2)
    print('Disposable namespace verified; no initial routes; all observer capability sets zero',flush=True)
    def run(mode, command=None):
        args = ['/usr/bin/setpriv','--bounding-set=-all','--inh-caps=-all','--ambient-caps=-all','--no-new-privs',sys.executable,str(Path(__file__).resolve()),'--observer',mode]
        p = subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,cwd=ROOT)
        try:
            if command:
                if not select.select([p.stdout],[],[],10)[0] or p.stdout.readline().strip() != 'READY':
                    raise RuntimeError('observer not ready')
                ip(*command)
            out,err = p.communicate(input='CHECK\n' if command else None,timeout=12)
            if p.returncode:
                raise RuntimeError(f'observer failed: {out} {err}')
            print(out,end='',flush=True)
            return sum(line.startswith('PASS ') for line in out.splitlines())
        finally:
            if p.poll() is None:
                p.kill(); out,err=p.communicate(timeout=5); print(out,err,file=sys.stderr)
    n=run('coverage')
    n+=run('new-address', ('-4','addr','add','198.51.100.9/32','dev','lo'))
    n+=run('route change', ('-4','route','add','203.0.113.0/24','dev','nyxv0'))
    n+=run('policy rule change', ('-6','rule','add','pref','12345','from','2001:db8:1::/64','lookup','123'))
    assert n==12,n
    print('12/12 endpoint review cases PASS (native observation and pinned CLI)')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--outer-net'); p.add_argument('--outer-user'); p.add_argument('--observer')
    a=p.parse_args()
    if a.observer:
        observer(a.observer)
    elif a.outer_net and a.outer_user:
        parent(a.outer_net,a.outer_user)
    else:
        p.error('use the isolated launcher')
