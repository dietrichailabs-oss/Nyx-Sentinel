import json
import unittest
from contextlib import contextmanager
from unittest.mock import Mock, patch
from nyx_sentinel import windows_status as status
from nyx_sentinel.review_wire import AdmissionError, write_frame

SID = 'S-1-5-21-1-2-3-4'
D = 'a'*64

class StatusTests(unittest.TestCase):
    def test_explicit_config(self):
        for sid, digest in [(None,D),(SID,'bad'),(SID,D.upper())]:
            with self.assertRaises(AdmissionError):
                status.WindowsStatusEndpoint(sid,digest)
        with patch.object(status.winpipe,'connect') as connect:
            with self.assertRaises(AdmissionError):
                status.inspect_status(None)
            connect.assert_not_called()

    def exchange(self, **changes):
        response = dict(state='READY_FOR_REVIEW', digest=D, challenge='b'*64,
                        prefix_count=1, lease_seconds=30, mode='OFFLINE_REVIEW_ONLY',
                        firewall_active=False, traffic_verified=False)
        response.update(changes)
        raw = json.dumps(response).encode()
        stream = Mock()
        stream.recv.side_effect = [len(raw).to_bytes(4,'big'),raw]
        closed = []
        @contextmanager
        def connect(*args, **kwargs):
            try: yield stream
            finally: closed.append(True)
        with patch.object(status.winpipe,'connect',side_effect=connect) as opened:
            try: return status.inspect_status(status.WindowsStatusEndpoint(SID,D))
            finally:
                opened.assert_called_once_with(SID,timeout=1.5)
                sent = stream.sendall.call_args_list
                self.assertEqual(len(sent),1)
                self.assertEqual(json.loads(sent[0].args[0][4:]),{'op':'status'})
                self.assertEqual(closed,[True])

    def test_status_only_and_challenge_not_returned(self):
        self.assertIsNone(self.exchange().challenge)

    def test_refused_claims(self):
        for changes in (dict(digest='f'*64),dict(firewall_active=True),
                        dict(traffic_verified=True),dict(state='REVIEWED_INACTIVE'),
                        dict(extra='unexpected')):
            with self.subTest(changes=changes), self.assertRaises(AdmissionError):
                self.exchange(**changes)

if __name__ == '__main__': unittest.main()
