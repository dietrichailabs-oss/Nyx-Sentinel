"""Actual extracted service-payload checks, not installed systemd/native firewall.
Run only as existing root in an authorized disposable Linux test environment.
Uses temporary private /run directories; no package installation or elevation.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
from ipaddress import ip_network

from nyx_sentinel.enforcement import build_plan
from nyx_sentinel.lab_control import encode_plan
from nyx_sentinel.ranges import RangeRecord


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('deb', type=Path)
    args = p.parse_args()
    if os.geteuid() != 0:
        raise SystemExit('existing authorized root required')
    deb = args.deb.resolve()
    cases = []
    def passed(name):
        cases.append(name)
        print('PASS:', name, flush=True)
    with tempfile.TemporaryDirectory(prefix='ns-review-pkg-', dir='/run') as work:
        work = Path(work)
        work.chmod(0o755)
        extract = work / 'extract'
        subprocess.run(['dpkg-deb', '-R', str(deb), str(extract)], check=True)
        assert {p.name for p in (extract / 'DEBIAN').iterdir()} == {'control'}
        assert all(not f.is_symlink() and f.stat().st_uid == 0 and not f.stat().st_mode & 0o6022
                   for f in extract.rglob('*'))
        unit = extract / 'usr/lib/systemd/system/nyx-sentinel-review-preview.service'
        unit_text = unit.read_text()
        assert '[Install]' not in unit_text and 'CapabilityBoundingSet=CAP_CHOWN\n' in unit_text
        assert 'RestrictAddressFamilies=AF_UNIX\n' in unit_text and 'Restart=no\n' in unit_text
        subprocess.run(['systemd-analyze', 'verify', str(unit)], check=True)
        passed('extracted package root ownership, no maintainer scripts, static unit and systemd syntax')
        entry = extract / 'usr/lib/nyx-sentinel-review-preview/entry.py'
        d = work / 'state'; d.mkdir(mode=0o750); os.chown(d, 0, 65534)
        net = ip_network('8.8.8.0/24')
        plan = build_plan([RangeRecord(int(net.network_address), int(net.broadcast_address), 4)],
                          essential=['1.1.1.1'], lease_seconds=5)
        plan_path = d / 'approved-plan.json'; plan_path.write_bytes(encode_plan(plan)); plan_path.chmod(0o600)
        settings = {'client_uid':65534, 'client_gid':65534, 'digest':plan.digest, 'lifetime':15}
        cfg = d / 'service.json'
        def config(data):
            cfg.write_text(json.dumps(data)); cfg.chmod(0o600)
        config(settings)
        # Enforce the unit's capability limit in the direct process; does not
        # imply that systemd applied its other sandbox restrictions.
        cmd = ['setpriv', '--bounding-set=-all,+chown', '--no-new-privs', '/usr/bin/python3', '-I', '-B', '-S', str(entry), '--directory', str(d)]
        def run_refusal(label, command=cmd, **kwargs):
            result = subprocess.run(command, capture_output=True, text=True, timeout=5, **kwargs)
            assert result.returncode == 2 and 'REFUSED' in result.stdout + result.stderr, result
            assert not (d / 'review.sock').exists()
            passed(label)
        for field, value in [('client_uid', 0), ('client_gid', 0), ('lifetime', 301), ('digest', 'F'*64)]:
            config({**settings, field:value}); run_refusal(f'invalid {field} refused')
        config({**settings, 'activation':True}); run_refusal('unexpected activation field refused')
        cfg.write_text('{"client_uid":65534,"client_uid":65534}'); run_refusal('duplicate configuration refused')
        config({**settings, 'digest':'f'*64}); run_refusal('wrong approved digest refused before listen')
        config(settings); cfg.chmod(0o644); run_refusal('non-private settings refused'); cfg.chmod(0o600)
        real = d / 'saved-settings'; cfg.rename(real); cfg.symlink_to(real)
        run_refusal('symlink settings refused'); cfg.unlink(); real.rename(cfg)
        run_refusal('ordinary UID cannot launch service', ['/usr/bin/python3','-I','-B','-S',str(entry),'--directory',str(d)],
                    user=65534, group=65534, extra_groups=[])
        rogue = work / 'rogue'; rogue.mkdir(); (rogue / 'nyx_sentinel.py').write_text('raise RuntimeError("imported rogue module")')
        process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                   env={**os.environ,'PYTHONPATH':str(rogue),'PYTHONHOME':str(rogue)})
        try:
            assert select.select([process.stdout], [], [], 5)[0], 'readiness timeout'
            ready = process.stdout.readline().strip()
            assert ready == 'REVIEW_SERVICE_READY_INACTIVE', ready
            status = dict(line.split(':',1) for line in Path(f'/proc/{process.pid}/status').read_text().splitlines() if ':' in line)
            assert int(status['CapEff'].strip(),16) == int(status['CapBnd'].strip(),16) == 1
            assert status['NoNewPrivs'].strip() == '1'
            passed('real packaged process starts with CAP_CHOWN only, NoNewPrivs, injected Python path ignored')
            second = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            assert second.returncode == 2 and 'another review service owns the lock' in second.stdout
            passed('second packaged process refuses live generation lock')
            child = Path(__file__).with_name('smoke_review_broker.py').resolve()
            for uid, approved in [(65533,False),(65534,True)]:
                result = subprocess.run([sys.executable,str(child),'--child',str(d),str(uid),'65534','yes' if approved else 'no'],
                                        user=uid,group=65534,extra_groups=[],timeout=5)
                assert result.returncode == 0
                passed('approved UID reviews inactive digest' if approved else 'wrong UID refused despite matching group')
            out,_ = process.communicate(timeout=5)
            assert process.returncode == 0 and 'REVIEW_SERVICE_CLOSED CANCELLED' in out, out
            assert not (d/'review.sock').exists() and (d/'review.lock').exists()
            passed('review disconnect consumes generation and removes owned endpoint only')
        finally:
            if process.poll() is None:
                process.kill(); process.communicate(timeout=5)
        process = subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        try:
            assert select.select([process.stdout],[],[],5)[0]
            assert process.stdout.readline().strip() == 'REVIEW_SERVICE_READY_INACTIVE'
            process.send_signal(signal.SIGTERM)
            out,_ = process.communicate(timeout=5)
            assert process.returncode == 0 and 'REVIEW_SERVICE_CLOSED STOPPED' in out
            assert not (d/'review.sock').exists()
            passed('SIGTERM stops packaged process and cleans owned socket')
        finally:
            if process.poll() is None:
                process.kill(); process.communicate(timeout=5)
        config({**settings, 'lifetime':1})
        expired = subprocess.run(cmd,capture_output=True,text=True,timeout=5)
        assert expired.returncode == 0 and 'REVIEW_SERVICE_CLOSED SERVICE_DEADLINE' in expired.stdout
        assert not (d/'review.sock').exists()
        passed('idle deadline expires and removes owned endpoint')
        config(settings)
        # Do not destroy an unknown endpoint even if it is in the approved directory.
        unknown = d/'review.sock'; unknown.write_text('foreign'); unknown.chmod(0o600)
        result = subprocess.run(cmd,capture_output=True,text=True,timeout=5)
        assert result.returncode == 2 and 'socket path already exists' in result.stdout
        assert unknown.read_text() == 'foreign'
        passed('pre-existing unknown endpoint retained')
    print(f'{len(cases)}/{len(cases)} actual extracted package checks passed; no installed systemd service or firewall operations.',flush=True)


if __name__ == '__main__':
    main()
