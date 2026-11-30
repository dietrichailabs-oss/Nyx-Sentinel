import json
import os
import socket
import struct
import threading
import unittest
from ipaddress import ip_network
from nyx_sentinel.enforcement import build_plan
from nyx_sentinel.ranges import RangeRecord
from nyx_sentinel.service_admission import (
    AdmissionError, MAX_MESSAGE, MAX_REQUESTS_PER_SESSION, ReviewSession,
    linux_peer_uid, parse_request, read_frame, serve_review_connection, write_frame,
)


def plan():
    n = ip_network('8.8.8.0/24')
    return build_plan([RangeRecord(int(n.network_address), int(n.broadcast_address), 4)],
                      essential=['1.1.1.1'], lease_seconds=5)


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.plan = plan()
        self.now = 100
        self.session = ReviewSession(self.plan, authorized_uid=1234, clock=lambda: self.now)

    def ask(self, req, uid=1234):
        return self.session.handle(json.dumps(req).encode(), peer_uid=uid)

    def review(self):
        return self.ask({'op': 'review', 'digest': self.plan.digest})

    def test_no_activation_command(self):
        for op in ('apply', 'activate', 'exec', 'start', 'renew'):
            with self.assertRaises(AdmissionError):
                self.ask({'op': op})
        self.assertFalse(self.ask({'op': 'status'})['firewall_active'])

    def test_review_is_bound_to_digest_and_inactive(self):
        result = self.review()
        self.assertEqual(result['digest'], self.plan.digest)
        self.assertEqual(result['state'], 'REVIEWED_INACTIVE')
        self.assertFalse(result['firewall_active'])
        self.assertFalse(result['traffic_verified'])

    def test_unauthorized_uid_never_discloses_metadata(self):
        for uid in (0, 999, True, '1234'):
            with self.assertRaises(AdmissionError):
                self.ask({'op': 'status'}, uid)
        self.assertEqual(self.ask({'op': 'status'})['state'], 'READY_FOR_REVIEW')

    def test_wrong_digest(self):
        with self.assertRaises(AdmissionError):
            self.ask({'op': 'review', 'digest': '0' * 64})
        self.assertEqual(self.ask({'op': 'status'})['state'], 'READY_FOR_REVIEW')

    def test_replay_rejected_without_extending_lease(self):
        self.review()
        self.now += 4
        with self.assertRaises(AdmissionError):
            self.review()
        self.now += 1
        self.assertEqual(self.ask({'op': 'status'})['state'], 'EXPIRED')
        with self.assertRaises(AdmissionError):
            self.review()

    def test_cancel_is_terminal_and_idempotent(self):
        self.review()
        for _ in range(2):
            self.assertEqual(self.ask({'op': 'cancel'})['state'], 'CANCELLED')
        with self.assertRaises(AdmissionError):
            self.review()

    def test_disconnect_revokes_review(self):
        self.review()
        self.session.disconnect()
        self.assertEqual(self.ask({'op': 'status'})['state'], 'CANCELLED')

    def test_request_budget(self):
        for _ in range(MAX_REQUESTS_PER_SESSION):
            self.ask({'op': 'status'})
        with self.assertRaises(AdmissionError):
            self.review()
        self.assertEqual(self.session._state, 'CANCELLED')

    def test_invalid_authorized_uid(self):
        for uid in (-1, True, '1234'):
            with self.assertRaises(AdmissionError):
                ReviewSession(self.plan, authorized_uid=uid)

    def test_request_schema_rejects_injection_and_duplicate_fields(self):
        invalid = [b'', b'{}', b'null', b'[]', b'{"op":true}', b'{"op":"status","uid":1234}',
                   b'{"op":"status","path":"/tmp/a"}', b'{"op":"status","op":"cancel"}',
                   b'{"op":"review","digest":true}', b'{"op":"review","digest":"ABC"}',
                   b'\xff', b' ' * (MAX_MESSAGE + 1), b'[' * 2000]
        for raw in invalid:
            with self.subTest(raw=raw[:80]), self.assertRaises(AdmissionError):
                parse_request(raw)


@unittest.skipUnless(hasattr(socket, 'SO_PEERCRED'), 'Linux peer credentials required')
class LocalTransportTests(unittest.TestCase):
    def setUp(self):
        self.plan = plan()

    def start(self, uid, timeout=1.0):
        server, client = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(client.close)
        client.settimeout(2)
        session = ReviewSession(self.plan, authorized_uid=uid)
        thread = threading.Thread(target=serve_review_connection, args=(server, session),
                                  kwargs={'timeout': timeout}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        return client, session, thread

    def test_real_kernel_peer_uid(self):
        a, b = socket.socketpair()
        with a, b:
            self.assertEqual(linux_peer_uid(a), os.geteuid())

    def test_authorized_connection_review_and_cancel(self):
        client, session, thread = self.start(os.geteuid())
        write_frame(client, {'op': 'review', 'digest': self.plan.digest})
        result = json.loads(read_frame(client))
        self.assertEqual(result['state'], 'REVIEWED_INACTIVE')
        write_frame(client, {'op': 'cancel'})
        self.assertEqual(json.loads(read_frame(client))['state'], 'CANCELLED')
        thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(client.recv(1), b'')

    def test_mismatched_os_identity_closes_without_reply(self):
        client, session, thread = self.start(os.geteuid() + 1)
        write_frame(client, {'op': 'status'})
        self.assertEqual(client.recv(1), b'')
        thread.join(2)
        self.assertFalse(thread.is_alive())

    def test_oversized_frame_closes_without_reply(self):
        client, session, thread = self.start(os.geteuid())
        client.sendall(struct.pack('!I', MAX_MESSAGE + 1))
        self.assertEqual(client.recv(1), b'')
        thread.join(2)
        self.assertFalse(thread.is_alive())

    def test_truncated_frame_closes(self):
        client, session, thread = self.start(os.geteuid())
        client.sendall(struct.pack('!I', 100) + b'{}')
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(client.recv(1), b'')
        thread.join(2)
        self.assertFalse(thread.is_alive())

    def test_idle_connection_deadline_closes(self):
        client, session, thread = self.start(os.geteuid(), timeout=0.1)
        self.assertEqual(client.recv(1), b'')
        thread.join(2)
        self.assertFalse(thread.is_alive())

    def test_disconnect_cancels_review(self):
        client, session, thread = self.start(os.geteuid())
        write_frame(client, {'op': 'review', 'digest': self.plan.digest})
        self.assertEqual(json.loads(read_frame(client))['state'], 'REVIEWED_INACTIVE')
        client.close()
        thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(session.handle(b'{"op":"status"}', peer_uid=os.geteuid())['state'], 'CANCELLED')

    def test_non_unix_transport_refused(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
            with self.assertRaises(AdmissionError):
                linux_peer_uid(tcp)


if __name__ == '__main__':
    unittest.main()
