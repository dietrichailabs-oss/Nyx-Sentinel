"""Actual lower-UID clients against the M0.7 review service process.
Only for an already-authorized root Linux lab. No elevation/firewall/install.
"""
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile
from ipaddress import ip_network

from nyx_sentinel.enforcement import build_plan
from nyx_sentinel.lab_control import encode_plan
from nyx_sentinel.ranges import RangeRecord


def main():
    if not hasattr(socket, 'SO_PEERCRED') or os.geteuid() != 0:
        raise SystemExit('requires an already-authorized root Linux lab')
    uid = gid = 65534
    net = ip_network('8.8.8.0/24')
    plan = build_plan([RangeRecord(int(net.network_address), int(net.broadcast_address), 4)],
                      essential=['1.1.1.1'], lease_seconds=5)
    with tempfile.TemporaryDirectory(prefix='ns-m07-review-', dir='/run') as directory:
        os.chown(directory, 0, gid); os.chmod(directory, 0o750)
        path = Path(directory, 'approved-plan.json')
        path.write_bytes(encode_plan(plan)); path.chmod(0o600)
        command = [sys.executable, '-m', 'nyx_sentinel.review_service', '--directory', directory,
                   '--service-uid', '0', '--client-uid', str(uid), '--client-gid', str(gid),
                   '--approve-digest', plan.digest, '--lifetime', '15']
        p = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            assert select.select([p.stdout], [], [], 5)[0], 'readiness timeout'
            assert p.stdout.readline().strip() == 'REVIEW_SERVICE_READY_INACTIVE'
            for child_uid, approved in ((65533, False), (uid, True)):
                result = subprocess.run([sys.executable, str(Path(__file__).with_name('smoke_review_broker.py').resolve()),
                                         '--child', directory, str(child_uid), str(gid), 'yes' if approved else 'no'],
                                        user=child_uid, group=gid, extra_groups=[], timeout=5)
                assert result.returncode == 0
                if approved:
                    print('PASS: authorized lower UID authenticated service process and reviewed inactive policy')
                else:
                    print('PASS: unauthorized lower UID refused despite matching socket group')
            out, _ = p.communicate(timeout=5)
            assert p.returncode == 0 and 'REVIEW_SERVICE_CLOSED CANCELLED' in out, out
            assert not (Path(directory) / 'review.sock').exists()
            print('PASS: disconnect consumed generation, process exited and owned socket was removed')
        finally:
            if p.poll() is None:
                p.kill(); p.communicate(timeout=5)
    print('3/3 cross-UID subprocess checks passed; no firewall rules modified.')


if __name__ == '__main__':
    main()
