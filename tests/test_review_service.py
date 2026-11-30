import json
import os
from pathlib import Path
import signal
import select
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from ipaddress import ip_network
from unittest.mock import patch

from nyx_sentinel.enforcement import build_plan
from nyx_sentinel.lab_control import encode_plan
from nyx_sentinel.ranges import RangeRecord
from nyx_sentinel.review_broker import (LinuxReviewListener, ReviewGeneration, connect_review,
                                        _protected_directory)
from nyx_sentinel.review_service import load_service_plan, service_lock, run_review_service
from nyx_sentinel.service_admission import AdmissionError, read_frame, write_frame


@unittest.skipUnless(hasattr(socket, 'SO_PEERCRED'), 'Linux credentials required')
class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.uid, self.gid = os.geteuid(), os.getegid()
        try:
            tmp = tempfile.TemporaryDirectory(prefix='ns-service-', dir=('/run' if self.uid == 0 else Path.home()))
            self.addCleanup(tmp.cleanup)
            self.path = _protected_directory(tmp.name, self.uid)
        except (OSError, AdmissionError):
            self.skipTest('no protected test directory available')
        self.planfile = self.path / 'approved-plan.json'
        net = ip_network('8.8.8.0/24')
        self.plan = build_plan([RangeRecord(int(net.network_address), int(net.broadcast_address), 4)],
                               essential=['1.1.1.1'], lease_seconds=5)
        self.planfile.write_bytes(encode_plan(self.plan)); self.planfile.chmod(0o600)
        self.kw = dict(service_uid=self.uid, client_uid=self.uid, client_gid=self.gid,
                       digest=self.plan.digest)
        self.sock = self.path / 'review.sock'
        self.lock = self.path / 'review.lock'

    def load(self, digest=None):
        return load_service_plan(self.path, service_uid=self.uid,
                                 digest=self.plan.digest if digest is None else digest)

    def test_exact_private_plan(self):
        self.assertEqual(self.load(), self.plan)
        self.planfile.chmod(0o400)
        self.assertEqual(self.load(), self.plan)

    def test_wrong_digest(self):
        with self.assertRaises(AdmissionError): self.load('0'*64)

    def test_public_plan_refused(self):
        self.planfile.chmod(0o644)
        with self.assertRaises(AdmissionError): self.load()

    def test_symlink_plan_refused(self):
        target = self.path / 'target'; self.planfile.rename(target); self.planfile.symlink_to(target)
        with self.assertRaises(OSError): self.load()

    def test_hardlinked_plan_refused(self):
        os.link(self.planfile, self.path / 'alias')
        with self.assertRaises(AdmissionError): self.load()

    def test_fifo_plan_refused_without_blocking(self):
        self.planfile.unlink(); os.mkfifo(self.planfile, 0o600)
        with self.assertRaises(AdmissionError): self.load()

    def test_lock_exclusive_and_persistent(self):
        with service_lock(self.path, service_uid=self.uid):
            before = self.lock.stat().st_ino
            with self.assertRaises(AdmissionError):
                with service_lock(self.path, service_uid=self.uid): pass
        with service_lock(self.path, service_uid=self.uid):
            self.assertEqual(self.lock.stat().st_ino, before)

    def test_lock_symlink_refused(self):
        self.lock.symlink_to(self.planfile)
        with self.assertRaises(OSError):
            with service_lock(self.path, service_uid=self.uid): pass
        self.assertEqual(self.load(), self.plan)

    def test_lock_unsafe_permissions_refused(self):
        self.lock.touch(mode=0o644)
        with self.assertRaises(AdmissionError):
            with service_lock(self.path, service_uid=self.uid): pass

    def test_lock_hardlink_refused(self):
        os.link(self.planfile, self.lock)
        with self.assertRaises(AdmissionError):
            with service_lock(self.path, service_uid=self.uid): pass

    def test_stop_before_listen(self):
        stop = threading.Event(); stop.set()
        self.assertEqual(run_review_service(self.path, **self.kw, stop=stop), 'STOPPED_BEFORE_LISTEN')
        self.assertFalse(self.sock.exists())

    def test_deadline_cleanup(self):
        self.assertEqual(run_review_service(self.path, **self.kw, lifetime=0.05,
                                            report=lambda _: None), 'SERVICE_DEADLINE')
        self.assertFalse(self.sock.exists())

    def test_invalid_lifetime(self):
        for bad in (True, 0, -1, 301, float('nan'), float('inf')):
            with self.subTest(bad=bad), self.assertRaises(AdmissionError):
                run_review_service(self.path, **self.kw, lifetime=bad)

    def stale(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.bind(str(self.sock)); self.sock.chmod(0o660)
        self.assertTrue(self.sock.exists())

    def test_stale_retained_by_default(self):
        self.stale()
        with self.assertRaises(AdmissionError): run_review_service(self.path, **self.kw, lifetime=0.1)
        self.assertTrue(self.sock.exists())

    def test_explicit_stale_recovery(self):
        self.stale(); events = []
        self.assertEqual(run_review_service(self.path, **self.kw, lifetime=0.05,
                                           recover_stale=True, report=events.append), 'SERVICE_DEADLINE')
        self.assertEqual(events, ['STALE_REVIEW_SOCKET_REMOVED', 'REVIEW_SERVICE_READY_INACTIVE'])
        self.assertFalse(self.sock.exists())

    def test_recovery_never_removes_regular_file(self):
        self.sock.write_text('keep')
        with self.assertRaises(AdmissionError):
            run_review_service(self.path, **self.kw, lifetime=0.1, recover_stale=True)
        self.assertEqual(self.sock.read_text(), 'keep')

    def test_recovery_never_removes_live_listener(self):
        gen = ReviewGeneration(self.plan, client_uid=self.uid)
        with LinuxReviewListener(self.path, gen, service_uid=self.uid, client_gid=self.gid):
            before = self.sock.stat().st_ino
            with self.assertRaises(AdmissionError):
                run_review_service(self.path, **self.kw, lifetime=0.1, recover_stale=True)
            self.assertEqual(self.sock.stat().st_ino, before)

    def test_recovery_retains_bound_not_listening_socket(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as endpoint:
            endpoint.bind(str(self.sock)); self.sock.chmod(0o660)
            with self.assertRaises(AdmissionError):
                run_review_service(self.path, **self.kw, lifetime=0.1, recover_stale=True)
            self.assertTrue(self.sock.exists())

    def test_recovery_refuses_wrong_socket_mode(self):
        self.stale(); self.sock.chmod(0o666)
        with self.assertRaises(AdmissionError):
            run_review_service(self.path, **self.kw, lifetime=0.1, recover_stale=True)
        self.assertTrue(self.sock.exists())

    def test_recovery_refuses_changed_identity(self):
        self.stale()
        with patch('nyx_sentinel.review_service._socket_identity', side_effect=[(1, 1), (1, 2)]):
            with self.assertRaises(AdmissionError):
                run_review_service(self.path, **self.kw, lifetime=0.1, recover_stale=True)
        self.assertTrue(self.sock.exists())

    def command(self, *args):
        return [sys.executable, '-m', 'nyx_sentinel.review_service', '--directory', str(self.path),
                '--service-uid', str(self.uid), '--client-uid', str(self.uid), '--client-gid', str(self.gid),
                '--approve-digest', self.plan.digest, '--lifetime', '5', *args]

    def spawn(self, *args):
        p = subprocess.Popen(self.command(*args), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.addCleanup(self.dispose, p)
        ready, _, _ = select.select([p.stdout], [], [], 3)
        self.assertTrue(ready, 'review process did not report readiness')
        self.assertEqual(p.stdout.readline().strip(), 'REVIEW_SERVICE_READY_INACTIVE')
        self.assertIsNone(p.poll())
        return p

    @staticmethod
    def dispose(p):
        if p.poll() is None:
            p.kill()
        p.communicate(timeout=5)

    def test_real_process_signal_cleanup_and_singleton(self):
        p = self.spawn()
        competitor = subprocess.run(self.command('--recover-stale-socket'), capture_output=True, text=True, timeout=3)
        self.assertEqual(competitor.returncode, 2)
        self.assertIn('another review service owns the lock', competitor.stdout)
        p.send_signal(signal.SIGTERM)
        out, _ = p.communicate(timeout=3)
        self.assertEqual(p.returncode, 0); self.assertIn('REVIEW_SERVICE_CLOSED STOPPED', out)
        self.assertFalse(self.sock.exists())

    def test_real_process_kill_and_explicit_restart(self):
        p = self.spawn(); p.kill(); p.communicate(timeout=3)
        self.assertTrue(self.sock.exists())
        refusal = subprocess.run(self.command(), capture_output=True, text=True, timeout=3)
        self.assertEqual(refusal.returncode, 2); self.assertTrue(self.sock.exists())
        restarted = subprocess.run(self.command('--recover-stale-socket', '--lifetime', '0.1'),
                                   capture_output=True, text=True, timeout=3)
        self.assertEqual(restarted.returncode, 0); self.assertIn('STALE_REVIEW_SOCKET_REMOVED', restarted.stdout)
        self.assertFalse(self.sock.exists())

    def test_real_process_review_and_disconnect(self):
        p = self.spawn()
        with connect_review(self.path, service_uid=self.uid, client_gid=self.gid) as c:
            write_frame(c, {'op':'status'}); status = json.loads(read_frame(c))
            write_frame(c, {'op':'review','digest':self.plan.digest,'challenge':status['challenge']})
            result = json.loads(read_frame(c))
            self.assertEqual(result['state'], 'REVIEWED_INACTIVE'); self.assertFalse(result['firewall_active'])
        out, _ = p.communicate(timeout=3)
        self.assertEqual(p.returncode, 0); self.assertIn('REVIEW_SERVICE_CLOSED CANCELLED', out)
        self.assertFalse(self.sock.exists())


if __name__ == '__main__':
    unittest.main()
