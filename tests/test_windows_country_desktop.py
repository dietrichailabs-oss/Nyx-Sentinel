import json
from queue import SimpleQueue
import socket
from threading import Thread
from types import SimpleNamespace
import unittest

from native.windows.country_desktop_broker import confirmed_commit
from nyx_sentinel.enforcement import build_plan
from nyx_sentinel.ranges import parse_list
from nyx_sentinel.review_wire import AdmissionError, write_frame
from nyx_sentinel.windows_country_desktop import Client, WindowsCountryApproval, serve_session
from nyx_sentinel.windows_country_lab import country_app_payload
from nyx_sentinel.winpipe import _pipe_name


class MemoryStream:
    def __init__(self, chunks):
        self.raw = b''
        self.responses = []
        for obj in chunks:
            write_frame(SimpleNamespace(sendall=self.append), obj)

    def append(self, raw):
        self.raw += raw

    def recv(self, n):
        out, self.raw = self.raw[:n], self.raw[n:]
        return out

    def sendall(self, raw):
        self.responses.append(json.loads(raw[4:].decode('ascii')))


class PairEndpoint:
    def __init__(self, sock):
        self.sock = sock

    def recv(self, n):
        return self.sock.recv(n)

    def sendall(self, data):
        return self.sock.sendall(data)


class Trial:
    def __init__(self, *, finish_ok=True):
        self.cleaned = False
        self.finish_ok = finish_ok

    def committed(self):
        return True

    def finished(self):
        return False

    def finish(self):
        if not self.finish_ok:
            raise AdmissionError('cleanup failed')
        self.cleaned = True


class WindowsCountryDesktopTests(unittest.TestCase):
    def setUp(self):
        self.plan = build_plan(parse_list(b'8.8.8.0/24\n2606:4700:1000::/48'),
                               essential=('8.8.8.8/32',))
        p = self.plan
        self.approved = WindowsCountryApproval('test', p.digest, p.prefix_count, p.lease_seconds)

    def test_exact_status_apply_poll_stop_roundtrip(self):
        worker, errors = Trial(), SimpleQueue()
        c, s = socket.socketpair()
        with c, s:
            c.settimeout(4)
            s.settimeout(4)
            def server():
                try:
                    serve_session(PairEndpoint(s), self.plan, lambda: worker)
                except Exception as exc:
                    errors.put(exc)
            thread = Thread(target=server, daemon=True)
            thread.start()
            handle = Client(PairEndpoint(c), self.approved)
            _, challenge = handle.request({'op':'status'}, 'READY')
            handle.request({'op':'apply','digest':self.plan.digest,'challenge':challenge}, 'STARTING')
            handle.request({'op':'poll'}, 'ACTIVE')
            handle.request({'op':'cancel'}, 'OFF_CONFIRMED')
            thread.join(4)
            self.assertFalse(thread.is_alive())
            self.assertTrue(errors.empty())
            self.assertTrue(worker.cleaned)

    def test_disconnect_always_settles_worker_without_off_receipt(self):
        from unittest.mock import patch
        worker = Trial()
        stream = MemoryStream([{'op':'status'}, {'op':'apply','digest':self.plan.digest,'challenge':'b'*64}])
        with patch('nyx_sentinel.windows_country_desktop.secrets.token_hex', return_value='b'*64):
            with self.assertRaises(AdmissionError):
                serve_session(stream, self.plan, lambda: worker)
        self.assertTrue(worker.cleaned)
        self.assertEqual([x['state'] for x in stream.responses], ['READY','STARTING'])

    def test_failed_cleanup_never_reports_off(self):
        from unittest.mock import patch
        worker = Trial(finish_ok=False)
        stream = MemoryStream([{'op':'status'}, {'op':'apply','digest':self.plan.digest,'challenge':'c'*64},
                               {'op':'cancel'}])
        with patch('nyx_sentinel.windows_country_desktop.secrets.token_hex', return_value='c'*64):
            with self.assertRaises(AdmissionError):
                serve_session(stream, self.plan, lambda: worker)
        self.assertEqual([x['state'] for x in stream.responses], ['READY','STARTING'])

    def test_separate_fixed_endpoint(self):
        self.assertNotEqual(_pipe_name(True), _pipe_name(False))
        with self.assertRaises(AdmissionError):
            _pipe_name('caller supplied path')

    def test_wrong_digest_gets_no_activation(self):
        stream = MemoryStream([{'op':'status'}, {'op':'apply','digest':'0'*64,'challenge':'0'*64}])
        with self.assertRaises(AdmissionError):
            serve_session(stream, self.plan, lambda: self.fail('activated wrong digest'))
        self.assertEqual([x['state'] for x in stream.responses], ['READY'])

    def test_rejects_receipt_claiming_packet_proof(self):
        a = self.approved
        stream = MemoryStream([{'mode':'WINDOWS_COUNTRY_APP_LAB','state':'ACTIVE',
                                'digest':a.digest,'challenge':None,'prefixes':a.count,
                                'lease':a.lease_seconds,'traffic_verified':True}])
        with self.assertRaises(AdmissionError):
            Client(stream, a).request({'op':'poll'}, 'ACTIVE')

    def test_commit_requires_exact_scoped_order_and_known_keys(self):
        p = self.plan
        count, _ = country_app_payload(p, p.digest, exact=True)
        keys = [f'{i+1:08x}-0000-0000-0000-000000000001' for i in range(count+1)]
        rows = [f'WFP_V2_SUBLAYER {keys[0]}']
        rows += [f'WFP_V2_FILTER_KEY {key}' for key in keys[1:]]
        rows += [f'WFP_GROUP_PROBE group_size=1 conditions={p.prefix_count*2} filters={count} install_ms=1 '
                 'readback_ms=2 helper_private_bytes_before=3 helper_private_bytes_active=4 '
                 'scope=DEDICATED_TEST_APP native_packet_equivalence=NOT_ESTABLISHED']
        rows += [f'WFP_V2_FILTER_READBACK {key} {i+1}' for i, key in enumerate(keys[1:])]
        rows += [f'WFP_V2_COMMITTED {count} lease={p.lease_seconds}s']
        raw = ('\r\n'.join(rows)+'\r\n').encode()
        self.assertTrue(confirmed_commit(raw, count, p.lease_seconds, p.prefix_count*2))
        self.assertFalse(confirmed_commit(raw[:-4], count, p.lease_seconds, p.prefix_count*2))
        with self.assertRaises(AdmissionError):
            confirmed_commit(raw.replace(b'DEDICATED_TEST_APP', b'UNSCOPED'), count, p.lease_seconds, p.prefix_count*2)

        with self.assertRaises(AdmissionError):
            confirmed_commit(raw, count, p.lease_seconds, p.prefix_count*2+1)
        with self.assertRaises(AdmissionError):
            confirmed_commit(raw.replace(b'group_size=1', b'group_size=32'), count, p.lease_seconds, count)
