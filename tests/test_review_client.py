import json
import os
import socket
import unittest
from unittest.mock import patch
from contextlib import contextmanager
from nyx_sentinel.review_client import ReviewEndpoint, parse_response, run_review_client
from nyx_sentinel.service_admission import AdmissionError, read_frame, write_frame
from nyx_sentinel.__main__ import run
import threading
from io import StringIO
from contextlib import redirect_stderr

D = 'a' * 64
C = 'b' * 64
EP = ReviewEndpoint('/run/sentinel-review', 0, 1000, D) if os.name == 'posix' else None


def response(state='READY_FOR_REVIEW', **changes):
    obj = dict(state=state, digest=D, challenge=C if state == 'READY_FOR_REVIEW' else None,
               prefix_count=10, lease_seconds=5, mode='OFFLINE_REVIEW_ONLY',
               firewall_active=False, traffic_verified=False)
    obj.update(changes)
    return obj


class ValidationTests(unittest.TestCase):
    def parse(self, **changes):
        return parse_response(json.dumps(response(**changes)).encode(), digest=D, expected_state='READY_FOR_REVIEW')

    def test_valid(self):
        self.assertEqual(self.parse().challenge, C)

    def test_reject_field_changes(self):
        for changes in ({'digest':'b'*64}, {'challenge':None}, {'challenge':'bad'},
                        {'state':'ACTIVE'}, {'mode':'LIVE'}, {'firewall_active':True},
                        {'traffic_verified':True}, {'firewall_active':0}, {'prefix_count':True},
                        {'prefix_count':-1}, {'prefix_count':250001}, {'lease_seconds':True},
                        {'lease_seconds':301}, {'lease_seconds':4}, {'extra':'x'}):
            with self.subTest(changes=changes), self.assertRaises(AdmissionError):
                self.parse(**changes)

    def test_duplicate_fields(self):
        raw = json.dumps(response()).replace('"state":', '"state":"READY_FOR_REVIEW","state":')
        with self.assertRaises(AdmissionError):
            parse_response(raw.encode(), digest=D, expected_state='READY_FOR_REVIEW')

    def test_bad_json(self):
        for raw in (b'[]', b'{', b'\xff', b'null'):
            with self.subTest(raw=raw), self.assertRaises(AdmissionError):
                parse_response(raw, digest=D, expected_state='READY_FOR_REVIEW')

    def test_consumed_challenge(self):
        with self.assertRaises(AdmissionError):
            parse_response(json.dumps(response('CANCELLED', challenge=C)).encode(), digest=D,
                           expected_state='CANCELLED')

    def test_invalid_endpoint(self):
        for args in (('relative', 0, 1, D), ('/run/x', True, 1, D),
                     ('/run/x', 0, -1, D), ('/run/x', 0, 1, 'bad')):
            with self.subTest(args=args), self.assertRaises(AdmissionError):
                ReviewEndpoint(*args)

    def test_partial_gui_endpoint_refused_before_launch(self):
        with redirect_stderr(StringIO()), patch('nyx_sentinel.gui.launch') as launch:
            self.assertEqual(run(['gui', '--review-directory', '/run/x']), 2)
            launch.assert_not_called()


@unittest.skipUnless(os.name == 'posix', 'Linux review transport only')
class ExchangeTests(unittest.TestCase):
    def exercise(self, responses, *, review=False, fail=False):
        a, b = socket.socketpair()
        requests = []
        errors = []
        def server():
            with b:
                b.settimeout(2)
                try:
                    for obj in responses:
                        requests.append(json.loads(read_frame(b)))
                        write_frame(b, obj)
                    # All paths must close the socket instead of retrying.
                    self.assertEqual(b.recv(1), b'')
                except Exception as exc:
                    errors.append(exc)
        t = threading.Thread(target=server)
        t.start()
        try:
            with patch('nyx_sentinel.review_client.connect_review', return_value=a) as connect:
                if fail:
                    with self.assertRaises(AdmissionError):
                        run_review_client(EP, exercise_review=review)
                    result = None
                else:
                    result = run_review_client(EP, exercise_review=review)
                connect.assert_called_once()
        finally:
            a.close()
            t.join(3)
        self.assertFalse(t.is_alive())
        self.assertEqual(errors, [])
        return requests, result

    def test_status_only(self):
        req, res = self.exercise([response()])
        self.assertEqual(req, [{'op':'status'}])
        self.assertIsNone(res.challenge)

    def test_review_then_cancel(self):
        req, res = self.exercise([response(), response('REVIEWED_INACTIVE'), response('CANCELLED')], review=True)
        self.assertEqual(req, [{'op':'status'}, {'op':'review','digest':D,'challenge':C}, {'op':'cancel'}])
        self.assertEqual(res.state, 'CANCELLED')

    def test_wrong_digest_never_reviews(self):
        req, _ = self.exercise([response(digest='c'*64)], review=True, fail=True)
        self.assertEqual(req, [{'op':'status'}])

    def test_changed_metadata_stops(self):
        req, _ = self.exercise([response(), response('REVIEWED_INACTIVE', prefix_count=9)], review=True, fail=True)
        self.assertEqual(len(req), 2)

    def test_bad_cancellation_no_success(self):
        self.exercise([response(), response('REVIEWED_INACTIVE'), response('CANCELLED', traffic_verified=True)], review=True, fail=True)

    def test_invalid_deadline_no_connect(self):
        with patch('nyx_sentinel.review_client.connect_review') as connect:
            for timeout in (0, True, 2, float('nan')):
                with self.assertRaises(AdmissionError):
                    run_review_client(EP, timeout=timeout)
            connect.assert_not_called()

    def test_connect_failure_no_fallback(self):
        with patch('nyx_sentinel.review_client.connect_review', side_effect=OSError('unavailable')) as connect:
            with self.assertRaises(OSError):
                run_review_client(EP, exercise_review=True)
            connect.assert_called_once()
