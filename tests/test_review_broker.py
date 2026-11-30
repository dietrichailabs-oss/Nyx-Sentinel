import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from ipaddress import ip_network
from unittest.mock import patch

from nyx_sentinel.enforcement import build_plan
from nyx_sentinel.ranges import RangeRecord
from nyx_sentinel.review_broker import (ReviewGeneration, LinuxReviewListener,
                                         connect_review, _protected_directory)
from nyx_sentinel.service_admission import AdmissionError, read_frame, write_frame


def make_plan():
    net = ip_network('8.8.8.0/24')
    return build_plan([RangeRecord(int(net.network_address), int(net.broadcast_address), 4)],
                      essential=['1.1.1.1'], lease_seconds=5)


def raw(**req):
    return json.dumps(req).encode()


class GenerationTests(unittest.TestCase):
    def setUp(self):
        self.now = 100
        self.g = ReviewGeneration(make_plan(), client_uid=1234, clock=lambda: self.now)

    def open(self):
        return self.g.open(1234)

    def review(self, token, **changes):
        req = dict(op='review', digest=self.g.digest, challenge=token)
        req.update(changes)
        return self.g.handle(token, raw(**req))

    def test_review_is_inactive(self):
        t = self.open()
        self.assertEqual(self.g.handle(t, raw(op='status'))['challenge'], t)
        result = self.review(t)
        self.assertFalse(result['firewall_active'])
        self.assertFalse(result['traffic_verified'])
        self.assertIsNone(result['challenge'])
        self.assertEqual(result['state'], 'REVIEWED_INACTIVE')

    def test_cross_connection_replay_rejected(self):
        a = self.open(); self.g.close(a)
        b = self.open(); self.assertNotEqual(a, b)
        with self.assertRaises(AdmissionError):
            self.review(b, challenge=a)
        self.assertEqual(self.review(b)['state'], 'REVIEWED_INACTIVE')

    def test_review_consumed_across_connections(self):
        a = self.open(); self.review(a); self.g.close(a)
        b = self.open()
        with self.assertRaises(AdmissionError):
            self.review(b)
        self.assertEqual(self.g.state, 'CANCELLED')

    def test_new_generation_rejects_old_nonce(self):
        a = self.open()
        other = ReviewGeneration(make_plan(), client_uid=1234)
        b = other.open(1234)
        with self.assertRaises(AdmissionError):
            other.handle(b, raw(op='review', digest=other.digest, challenge=a))

    def test_concurrent_session_refused(self):
        t = self.open()
        with self.assertRaises(AdmissionError):
            self.open()
        self.assertEqual(self.review(t)['state'], 'REVIEWED_INACTIVE')

    def test_wrong_identity(self):
        for uid in (0, 1235, True, '1234', -1):
            with self.subTest(uid=uid), self.assertRaises(AdmissionError):
                self.g.open(uid)
        self.assertEqual(self.g.state, 'READY_FOR_REVIEW')

    def test_stale_close_cannot_cancel_new_session(self):
        a = self.open(); self.g.close(a)
        b = self.open(); self.review(b); self.g.close(a)
        self.assertEqual(self.g.state, 'REVIEWED_INACTIVE')

    def test_stale_token_cannot_issue_cancel(self):
        a = self.open(); self.g.close(a); b = self.open()
        with self.assertRaises(AdmissionError):
            self.g.handle(a, raw(op='cancel'))
        self.assertEqual(self.review(b)['state'], 'REVIEWED_INACTIVE')

    def test_cancel_before_review_terminal(self):
        a = self.open(); self.g.handle(a, raw(op='cancel')); self.g.close(a)
        b = self.open()
        with self.assertRaises(AdmissionError):
            self.review(b)

    def test_expired_review_cannot_reopen(self):
        a = self.open(); self.review(a); self.now += 5; self.g.close(a)
        self.assertEqual(self.g.state, 'EXPIRED')
        b = self.open()
        with self.assertRaises(AdmissionError):
            self.review(b)

    def test_unsupported_and_duplicate_fields(self):
        t = self.open()
        for request in (raw(op='apply'), raw(op='status', uid=1234),
                        b'{"op":"status","op":"cancel"}', raw(op='review',digest='0'*64),
                        raw(op='review',digest=True,challenge=t)):
            with self.subTest(request=request), self.assertRaises(AdmissionError):
                self.g.handle(t, request)

    def test_wrong_digest_not_accepted(self):
        t = self.open()
        with self.assertRaises(AdmissionError):
            self.review(t, digest='0'*64)
        self.assertEqual(self.g.state, 'READY_FOR_REVIEW')


@unittest.skipUnless(hasattr(socket, 'SO_PEERCRED'), 'Linux credentials required')
class ListenerTests(unittest.TestCase):
    def setUp(self):
        self.uid = os.geteuid(); self.gid = os.getegid()
        # Under home, not shared /tmp. Skip on hosts whose home is not protected.
        try:
            self.tmp = tempfile.TemporaryDirectory(prefix='ns-review-', dir=('/run' if self.uid == 0 else Path.home()))
            self.addCleanup(self.tmp.cleanup)
            self.path = _protected_directory(self.tmp.name, self.uid)
        except (OSError, AdmissionError):
            self.skipTest('no protected test directory available')
        self.g = ReviewGeneration(make_plan(), client_uid=self.uid)

    def listener(self):
        return LinuxReviewListener(self.path, self.g, service_uid=self.uid, client_gid=self.gid)

    def run_server(self, listener, n=1):
        errors = []
        def run():
            try:
                for _ in range(n):
                    listener.serve_one(accept_timeout=1, session_timeout=1)
            except Exception as exc:
                errors.append(exc)
        th = threading.Thread(target=run, daemon=True); th.start()
        return th, errors

    def connect(self):
        return connect_review(self.path, service_uid=self.uid, client_gid=self.gid)

    def ask(self, client, **req):
        write_frame(client, req)
        return json.loads(read_frame(client))

    def finish(self, th, errors):
        th.join(3)
        self.assertFalse(th.is_alive()); self.assertEqual(errors, [])

    def test_real_socket_authenticated_round_trip_and_cleanup(self):
        with self.listener() as server:
            th, errors = self.run_server(server)
            with self.connect() as c:
                r = self.ask(c, op='status')
                r = self.ask(c, op='review', challenge=r['challenge'], digest=r['digest'])
                self.assertEqual(r['state'], 'REVIEWED_INACTIVE')
                self.assertFalse(r['firewall_active'])
            self.finish(th, errors)
            self.assertEqual(self.g.state, 'CANCELLED')
        self.assertFalse((self.path/'review.sock').exists())

    def test_actual_reconnect_cannot_replay(self):
        with self.listener() as server:
            th, errors = self.run_server(server, 2)
            with self.connect() as c:
                r = self.ask(c, op='status')
            with self.connect() as c:
                new = self.ask(c, op='status')
                self.assertNotEqual(new['challenge'], r['challenge'])
                write_frame(c, dict(op='review', challenge=r['challenge'], digest=r['digest']))
                self.assertEqual(c.recv(1), b'')
            self.finish(th, errors)
        self.assertEqual(self.g.state, 'READY_FOR_REVIEW')

    def test_existing_object_not_removed(self):
        path = self.path/'review.sock'; path.write_text('keep')
        with self.assertRaises(AdmissionError):
            with self.listener(): pass
        self.assertEqual(path.read_text(), 'keep')

    def test_reject_writable_parent(self):
        self.path.chmod(0o770)
        with self.assertRaises(AdmissionError):
            self.listener()
        self.path.chmod(0o700)

    def test_reject_symlink_directory(self):
        target = self.path/'target'; target.mkdir(mode=0o700)
        link = self.path/'link'; link.symlink_to(target, target_is_directory=True)
        with self.assertRaises(AdmissionError):
            _protected_directory(link, self.uid)

    def test_client_refuses_unsafe_socket_mode(self):
        with self.listener() as server:
            server.path.chmod(0o666)
            with self.assertRaises(AdmissionError):
                self.connect()

    def test_client_rejects_mismatched_kernel_server_uid(self):
        with self.listener():
            with patch('nyx_sentinel.review_broker.linux_peer_uid', return_value=self.uid+1):
                with self.assertRaises(AdmissionError):
                    self.connect()

    def test_server_wrong_uid_not_admitted(self):
        self.g = ReviewGeneration(make_plan(), client_uid=self.uid + 1)
        self.path.chmod(0o750)
        with self.listener() as server:
            th, errors = self.run_server(server)
            with self.connect() as c:
                self.assertEqual(c.recv(1), b'')
            self.finish(th, errors)


if __name__ == '__main__':
    unittest.main()
