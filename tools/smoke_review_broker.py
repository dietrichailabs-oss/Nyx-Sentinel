"""Isolated Linux review-transport test; run only in an already-authorized root lab.

Uses temporary /run directory, launches children with reduced identities, and
removes the socket and directory. No firewall, service install or elevation.
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from ipaddress import ip_network

from nyx_sentinel.enforcement import build_plan
from nyx_sentinel.ranges import RangeRecord
from nyx_sentinel.review_broker import ReviewGeneration, LinuxReviewListener, connect_review
from nyx_sentinel.service_admission import read_frame, write_frame


def child_test(directory, uid, gid, authorized):
    return subprocess.Popen([sys.executable, str(Path(__file__).resolve()), '--child',
                             directory, str(uid), str(gid), 'yes' if authorized else 'no'],
                            user=uid, group=gid, extra_groups=[])


def child_main(directory, uid, gid, authorized):
    assert os.geteuid() == uid
    with connect_review(directory, service_uid=0, client_gid=gid) as conn:
        if not authorized:
            assert conn.recv(1) == b''
        else:
            write_frame(conn, {'op':'status'})
            status = json.loads(read_frame(conn))
            write_frame(conn, {'op':'review', 'digest':status['digest'],
                               'challenge':status['challenge']})
            status = json.loads(read_frame(conn))
            assert status['state'] == 'REVIEWED_INACTIVE'
            assert status['firewall_active'] is False


def main():
    if not hasattr(socket, 'SO_PEERCRED') or os.geteuid() != 0:
        raise SystemExit('requires an already-authorized root Linux test environment')
    uid, gid = 65534, 65534
    net = ip_network('8.8.8.0/24')
    plan = build_plan([RangeRecord(int(net.network_address), int(net.broadcast_address), 4)],
                      essential=['1.1.1.1'], lease_seconds=5)
    with tempfile.TemporaryDirectory(prefix='ns-m06-review-', dir='/run') as directory:
        os.chown(directory, 0, gid); os.chmod(directory, 0o750)
        generation = ReviewGeneration(plan, client_uid=uid)
        with LinuxReviewListener(directory, generation, service_uid=0, client_gid=gid) as server:
            # Same socket group, incorrect UID: group admission alone is insufficient.
            pid = child_test(directory, 65533, gid, False)
            server.serve_one(accept_timeout=3, session_timeout=3)
            assert pid.wait(timeout=5) == 0
            assert generation.state == 'READY_FOR_REVIEW'
            print('PASS: wrong UID refused despite authorized socket group', flush=True)
            pid = child_test(directory, uid, gid, True)
            server.serve_one(accept_timeout=3, session_timeout=3)
            assert pid.wait(timeout=5) == 0
            assert generation.state == 'CANCELLED'
            print('PASS: different UID authenticates root service, review inactive; disconnect cancels', flush=True)
        assert not (Path(directory)/'review.sock').exists()
        print('PASS: owned socket removed on close', flush=True)
    print('3/3 review-transport smoke checks passed; no firewall rules modified.')


if __name__ == '__main__':
    if len(sys.argv) == 6 and sys.argv[1] == '--child':
        child_main(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5] == 'yes')
    else:
        main()
