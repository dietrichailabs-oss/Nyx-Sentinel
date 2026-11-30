"""Exercise actual extracted client/service over AF_UNIX in private network namespaces.

Requires existing root in a disposable Linux environment, explicit UID mappings,
no ambient network mutations, no firewall tools, no systemd installation.
"""
import argparse
import json
import os
from pathlib import Path
import select
import subprocess
import tempfile
from ipaddress import ip_address
from nyx_sentinel.enforcement import build_plan
from nyx_sentinel.lab_control import encode_plan
from nyx_sentinel.ranges import RangeRecord


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('desktop', type=Path)
    p.add_argument('service', type=Path)
    p.add_argument('--outer-net', required=True)
    p.add_argument('--outer-user', required=True)
    a = p.parse_args()
    assert os.geteuid() == 0 and os.readlink('/proc/self/ns/net') != a.outer_net
    assert os.readlink('/proc/self/ns/user') != a.outer_user
    assert '65534' in Path('/proc/self/uid_map').read_text()
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    subprocess.run(['ip','addr','add','192.0.2.9/32','dev','lo'],check=True)
    subprocess.run(['ip','-6','addr','add','2001:db8:1::9/128','dev','lo','nodad'],check=True)
    count = 0
    def passed(name):
        nonlocal count
        count += 1
        print('PASS:',name,flush=True)
    with tempfile.TemporaryDirectory(prefix='ns-endpoint-client-',dir='/run') as work:
        work = Path(work); work.chmod(0o755)
        client_dir=work/'client'; service_dir=work/'service'
        for deb,d in ((a.desktop,client_dir),(a.service,service_dir)):
            subprocess.run(['dpkg-deb','-x',str(deb.resolve()),str(d)],check=True)
        launcher=client_dir/'usr/bin/nyx-sentinel-preview'
        entry=service_dir/'usr/lib/nyx-sentinel-review-preview/entry.py'
        d=work/'state'; d.mkdir(mode=0o750); os.chown(d,0,65534)
        fixture=work/'client-plan.json'
        plan_path=d/'approved-plan.json'; cfg=d/'service.json'
        record=RangeRecord(int(ip_address('8.8.8.8')),int(ip_address('8.8.8.8')),4)
        essential=['127.0.0.0/8','::1/128','192.0.2.9/32','2001:db8:1::9/128']
        def make_plan(networks):
            return build_plan([record],essential=networks,lease_seconds=5)
        def provision(plan):
            plan_path.write_bytes(encode_plan(plan)); plan_path.chmod(0o600)
            cfg.write_text(json.dumps({'client_uid':65534,'client_gid':65534,'digest':plan.digest,'lifetime':20})); cfg.chmod(0o600)
            fixture.write_bytes(encode_plan(plan)); fixture.chmod(0o644)
        def start():
            cmd=['unshare','--net','setpriv','--bounding-set=-all,+chown','--no-new-privs','/usr/bin/python3','-I','-B','-S',str(entry),'--directory',str(d)]
            proc=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
            try:
                assert select.select([proc.stdout],[],[],5)[0]
                ready=proc.stdout.readline().strip()
                assert ready=='REVIEW_SERVICE_READY_INACTIVE',ready
                assert os.readlink(f'/proc/{proc.pid}/ns/net')!=os.readlink('/proc/self/ns/net')
                status=dict(line.split(':',1) for line in Path(f'/proc/{proc.pid}/status').read_text().splitlines() if ':' in line)
                assert int(status['CapEff'].strip(),16)==int(status['CapBnd'].strip(),16)==1
                assert status['NoNewPrivs'].strip()=='1'
                return proc
            except BaseException:
                proc.kill(); proc.communicate(); raise
        def child(plan,*opts,uid=65534):
            return subprocess.run(['setpriv',f'--reuid={uid}','--regid=65534','--clear-groups','--bounding-set=-all','--no-new-privs',str(launcher),'review-client','--review-directory',str(d),'--service-uid','0','--client-gid','65534','--approve-digest',plan.digest,*opts],capture_output=True,text=True,timeout=10)
        def refused(r, message):
            assert r.returncode==2 and not r.stdout and message in r.stderr,r
        def status(plan):
            r=child(plan); assert r.returncode==0,r
            assert json.loads(r.stdout)['state']=='READY_FOR_REVIEW'
        def stop(proc):
            if proc.poll() is None: proc.terminate()
            out,_=proc.communicate(timeout=5)
            assert proc.returncode==0 and not (d/'review.sock').exists(),out
        # Test-only scheduling hook after a REAL authenticated status response.
        # The production client, snapshot, kernel subscription, IPC and digest
        # validation are unchanged; only the timing of the next check is held.
        sync_code = """import os,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from nyx_sentinel import review_client as rc
from nyx_sentinel.lab_control import load_approved_plan
assert os.geteuid()==65534
s=dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
assert all(int(s[k].strip(),16)==0 for k in ('CapEff','CapPrm','CapBnd','CapAmb')) and s['NoNewPrivs'].strip()=='1'
endpoint=rc.ReviewEndpoint(sys.argv[2],0,65534,sys.argv[4])
plan=load_approved_plan(Path(sys.argv[3]),endpoint.digest)
original=rc._exchange
def exchange(*a,**kw):
    result=original(*a,**kw)
    if kw['state']=='READY_FOR_REVIEW':
        print('AUTHENTICATED_STATUS',flush=True)
        assert sys.stdin.readline().strip()=='CONTINUE'
    return result
rc._exchange=exchange
try:
    rc.run_endpoint_review_client(endpoint,plan)
except rc.AdmissionError as exc:
    assert 'network inventory invalidated' in str(exc),exc
    print('REFUSED_STALE_CLIENT_NETWORK',flush=True)
else:
    raise AssertionError('stale network accepted')
"""
        def change_during_status(plan):
            args=['setpriv','--reuid=65534','--regid=65534','--clear-groups','--bounding-set=-all','--no-new-privs','/usr/bin/python3','-I','-B','-c',sync_code,str(client_dir/'usr/lib/nyx-sentinel-preview'),str(d),str(fixture),plan.digest]
            c=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
            added=False
            try:
                assert select.select([c.stdout],[],[],5)[0]
                marker=c.stdout.readline().strip()
                assert marker=='AUTHENTICATED_STATUS',marker
                subprocess.run(['ip','addr','add','192.0.2.10/32','dev','lo'],check=True); added=True
                out,_=c.communicate('CONTINUE\n',timeout=5)
                assert c.returncode==0 and 'REFUSED_STALE_CLIENT_NETWORK' in out,out
            finally:
                if c.poll() is None: c.kill(); c.communicate(timeout=5)
                if added: subprocess.run(['ip','addr','del','192.0.2.10/32','dev','lo'],check=True)
        incomplete=make_plan(essential[:-1]); provision(incomplete)
        proc=start()
        try:
            refused(child(incomplete,'--exercise-review','--endpoint-plan',str(fixture)), 'essential coverage missing')
            status(incomplete)
            passed('real missing IPv6 endpoint refuses before consuming authenticated service generation')
        finally: stop(proc)
        approved=make_plan(essential); provision(approved); proc=start()
        try:
            passed('separate real service network namespace, CAP_CHOWN only and NoNewPrivs')
            refused(child(approved,'--endpoint-plan',str(fixture)),'requires --exercise-review')
            status(approved); passed('explicit exercise required; service remains unconsumed')
            fixture.write_bytes(encode_plan(incomplete))
            refused(child(approved,'--exercise-review','--endpoint-plan',str(fixture)),'digest does not match')
            status(approved); passed('client plan digest mismatch refuses before service review')
            fixture.write_bytes(encode_plan(approved))
            denied=child(approved,'--exercise-review','--endpoint-plan',str(fixture),uid=65533)
            assert denied.returncode==2 and not denied.stdout,denied
            status(approved); passed('wrong lower UID with matching group cannot consume generation')
            change_during_status(approved)
            status(approved); passed('actual kernel notification after authenticated status invalidates lower-UID client before consuming review')
            r=child(approved,'--exercise-review','--endpoint-plan',str(fixture))
            assert r.returncode==0 and not r.stderr,r
            report=json.loads(r.stdout); coverage=report['client_endpoint_review']
            assert report['state']=='CANCELLED' and report['digest']==approved.digest and not report['firewall_active'] and not report['traffic_verified']
            assert coverage['plan_digest']==approved.digest and coverage['status']=='OBSERVED_COVERAGE_ONLY' and not coverage['missing']
            assert coverage['scope']=='CALLING_CLIENT_NETWORK_NAMESPACE_ONLY' and not coverage['service_attestation'] and not coverage['dns_vpn_completeness'] and not coverage['activation_authorized'] and not coverage['activation_performed']
            passed('actual lower-UID packaged CLI observes IPv4/IPv6 endpoints and completes digest-bound review/cancel with explicit inactive scope')
            out,_=proc.communicate(timeout=5)
            assert proc.returncode==0 and 'REVIEW_SERVICE_CLOSED CANCELLED' in out and not (d/'review.sock').exists(),out
            passed('service closes and removes its owned socket after authenticated cancellation')
        finally:
            if proc.poll() is None: stop(proc)
    print(f'{count}/{count} actual isolated extracted client/service checks PASS; no firewall mutation or installed service.',flush=True)


if __name__=='__main__':
    main()
