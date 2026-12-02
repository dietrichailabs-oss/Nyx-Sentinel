import ctypes as C
import os
import socket
import threading
import unittest
from contextlib import contextmanager
from unittest.mock import Mock, patch
from nyx_sentinel import winpipe, windows_review
from nyx_sentinel.review_broker import ReviewGeneration
from nyx_sentinel.service_admission import AdmissionError, read_frame, write_frame
from test_review_broker import make_plan

SID = 'S-1-5-21-123-456-789-1001'
OTHER = 'S-1-5-21-123-456-789-1002'
ACL = [(0, 0, winpipe.SYSTEM_ACCESS, winpipe.SYSTEM_SID), (0, 0, winpipe.CLIENT_ACCESS, SID)]


class ScmAdapterTests(unittest.TestCase):
    def test_scm_status_fields_and_exit_categories(self):
        from nyx_sentinel import windows_scm as scm
        self.assertEqual(scm.status_fields(scm.RUNNING), (16, 4, 1, 0, 0, 0, 0))
        self.assertEqual(scm.status_fields(scm.START_PENDING), (16, 2, 0, 0, 0, 1, 10000))
        self.assertEqual(scm.status_fields(scm.STOP_PENDING), (16, 3, 0, 0, 0, 1, 10000))
        self.assertEqual(scm.status_fields(scm.STOPPED, 12), (16, 1, 0, 1066, 12, 0, 0))
        for state, code in ((9, 0), (scm.RUNNING, 2), (scm.STOPPED, 256), (scm.STOPPED, True)):
            with self.assertRaises(ValueError):
                scm.status_fields(state, code)

    def test_scm_adapter_rejects_nonfixture_names(self):
        from nyx_sentinel import windows_scm as scm
        with patch.object(scm.sys, 'platform', 'win32'):
            for name in ('Spooler', 'NyxSentinelStatusFixture_', 'NyxSentinelStatusFixture_' + 'a'*32 + ' '):
                with self.assertRaises(ValueError):
                    scm.run_status_service(name, lambda stop: 0)

    def test_scm_adapter_refuses_non_windows(self):
        from nyx_sentinel import windows_scm as scm
        with patch.object(scm.sys, 'platform', 'linux'):
            with self.assertRaises(ValueError):
                scm.run_status_service('NyxSentinelStatusFixture_' + 'a'*32, lambda stop: 0)


class PolicyTests(unittest.TestCase):
    def test_canonical_sid(self):
        for sid in (SID, 'S-1-12-1-4294967295-0-3-4'):
            self.assertEqual(winpipe.account_sid(sid), sid)

    def test_bad_sid(self):
        for value in (None, 1, '', 'S-1-5-18', 'S-1-5-32-544', SID+';WD',
                      'S-1-5-21-01-2-3-4', 'S-1-5-21-4294967296-2-3-4', SID+'\n', SID+'-1'):
            with self.subTest(value=value), self.assertRaises(AdmissionError):
                winpipe.account_sid(value)

    def test_no_instance_right(self):
        self.assertEqual(winpipe.CLIENT_ACCESS, 0x120103 | 0x80)
        self.assertEqual(winpipe.CLIENT_ACCESS & (4 | 0x10 | 0x40000000 | 0x40000 | 0x80000), 0)
        self.assertEqual(winpipe.pipe_sddl(SID), f'O:SYG:SYD:P(A;;0x1f01ff;;;SY)(A;;0x120183;;;{SID})')

    def test_acl_exact(self):
        winpipe.verify_pipe_acl(winpipe.SYSTEM_SID, True, ACL, SID)
        for owner, protected, aces in ((SID, True, ACL), (winpipe.SYSTEM_SID, False, ACL),
              (winpipe.SYSTEM_SID, True, ACL + [(0,0,1,OTHER)]),
              (winpipe.SYSTEM_SID, True, [ACL[0], (0,0,winpipe.CLIENT_ACCESS|4,SID)]),
              (winpipe.SYSTEM_SID, True, [ACL[0], (0,0,winpipe.CLIENT_ACCESS & ~0x80,SID)]),
              (winpipe.SYSTEM_SID, True, [ACL[0], (0,0,winpipe.CLIENT_ACCESS,OTHER)]),
              (winpipe.SYSTEM_SID, True, [ACL[0], (0,16,winpipe.CLIENT_ACCESS,SID)]),
              (winpipe.SYSTEM_SID, True, [])):
            with self.subTest(owner=owner, aces=aces), self.assertRaises(AdmissionError):
                winpipe.verify_pipe_acl(owner, protected, aces, SID)

    def test_bad_deadlines(self):
        for t in (True, 0, -1, float('nan'), 31, '1'):
            with self.assertRaises(AdmissionError): winpipe._deadline(t)

    def test_expired_deadline(self):
        with self.assertRaises(TimeoutError): winpipe._remaining(0)

    def test_native_guard(self):
        with patch.object(winpipe.os, 'name', 'posix'):
            with self.assertRaises(AdmissionError): winpipe._Api()


class AdapterTests(unittest.TestCase):
    def api(self):
        api = Mock()
        api.process_sid.return_value = SID
        api.CreateFileW.return_value = 123
        api.checked_handle.side_effect = lambda x:x
        return api

    def test_client_no_write_before_auth(self):
        api = self.api(); api.authenticate_pipe.side_effect = AdmissionError('bad ACL')
        with patch.object(winpipe, '_Api', return_value=api), self.assertRaises(AdmissionError):
            with winpipe.connect(SID): self.fail('untrusted stream exposed')
        api.CloseHandle.assert_called_once_with(123)
        api.SetNamedPipeHandleState.assert_not_called(); api.WriteFile.assert_not_called()

    def test_client_pins_identity_and_access(self):
        api = self.api()
        with patch.object(winpipe, '_Api', return_value=api):
            with winpipe.connect(SID) as stream:
                self.assertIsNone(stream.peer_sid)
        api.CreateFileW.assert_called_once_with(winpipe.PIPE_NAME, winpipe.CLIENT_ACCESS, 0, None, 3, 0x110000, None)
        api.authenticate_pipe.assert_called_once_with(123, SID)
        api.CloseHandle.assert_called_once_with(123)

    def test_client_access_refusal_phase_and_cleanup(self):
        for operation, error, opened in (
                ('checked_handle', winpipe.PipeOpenPermissionError, False),
                ('authenticate_pipe', winpipe.PipeAclPermissionError, True),
                ('check', winpipe.PipeModePermissionError, True)):
            api = self.api()
            getattr(api, operation).side_effect = PermissionError('private diagnostic')
            with self.subTest(operation=operation), patch.object(winpipe, '_Api', return_value=api):
                with self.assertRaises(error) as failure:
                    with winpipe.connect(SID): self.fail('refused stream exposed')
                self.assertNotIn('private diagnostic', str(failure.exception))
                if opened:
                    api.CloseHandle.assert_called_once_with(123)
                else:
                    api.CloseHandle.assert_not_called()
                api.WriteFile.assert_not_called()

    def test_stream_access_refusal_phase(self):
        api = self.api()
        api.ReadFile.return_value = False
        api.check.side_effect = PermissionError('private diagnostic')
        stream = winpipe._Stream(api, 123, winpipe._deadline(1))
        with patch.object(C, 'get_last_error', return_value=5, create=True), \
             patch.object(C, 'WinError', return_value=PermissionError('private diagnostic'), create=True):
            with self.assertRaises(winpipe.PipeReadPermissionError): stream.recv(1)
        with self.assertRaises(winpipe.PipeWritePermissionError): stream.sendall(b'x')

    def test_wrong_client_never_opens(self):
        api = self.api(); api.process_sid.return_value = OTHER
        with patch.object(winpipe, '_Api', return_value=api), self.assertRaises(AdmissionError):
            with winpipe.connect(SID): pass
        api.CreateFileW.assert_not_called()

    def test_server_requires_system_no_elevation(self):
        api = self.api()
        with patch.object(winpipe, '_Api', return_value=api), self.assertRaises(AdmissionError):
            with winpipe.listen(SID): pass
        api.CreateNamedPipeW.assert_not_called()

    def test_server_fixed_local_single_instance_and_cleanup(self):
        api = self.api(); api.process_sid.return_value = winpipe.SYSTEM_SID
        api.CreateNamedPipeW.return_value = 456; api.ConnectNamedPipe.return_value = 0
        with patch.object(winpipe, '_Api', return_value=api), patch.object(C,'get_last_error', return_value=535, create=True):
            with winpipe.listen(SID) as stream:
                self.assertEqual(stream.peer_sid,SID)
        args=api.CreateNamedPipeW.call_args.args
        self.assertEqual(args[:7],(winpipe.PIPE_NAME,0x80003,0x9,1,8192,8192,0))
        self.assertFalse(args[7]._obj.bInheritHandle)
        api.authenticate_pipe.assert_called_once_with(456,SID)
        api.CloseHandle.assert_called_once_with(456)

    def test_nowait_ready_is_not_authenticated_connection(self):
        api = self.api()
        api.process_sid.return_value = winpipe.SYSTEM_SID
        api.CreateNamedPipeW.return_value = 456
        api.ConnectNamedPipe.side_effect = [True, False, False]
        with patch.object(winpipe, '_Api', return_value=api), \
             patch.object(C, 'get_last_error', side_effect=[536, 535], create=True):
            with winpipe.listen(SID):
                self.assertEqual(api.ConnectNamedPipe.call_count, 3)
        api.CloseHandle.assert_called_once_with(456)

    def test_client_close_failure_cannot_report_success(self):
        api = self.api()
        api.CloseHandle.return_value = False
        with patch.object(winpipe, '_Api', return_value=api):
            with self.assertRaisesRegex(AdmissionError, 'cleanup unconfirmed'):
                with winpipe.connect(SID):
                    pass
        api.CloseHandle.assert_called_once_with(123)

    def test_server_close_failure_cannot_complete_session(self):
        api = self.api()
        api.process_sid.return_value = winpipe.SYSTEM_SID
        api.CreateNamedPipeW.return_value = 456
        api.ConnectNamedPipe.return_value = False
        api.CloseHandle.return_value = False
        with patch.object(winpipe, '_Api', return_value=api), \
             patch.object(C, 'get_last_error', return_value=535, create=True):
            with self.assertRaisesRegex(AdmissionError, 'cleanup unconfirmed'):
                with winpipe.listen(SID):
                    pass
        api.CloseHandle.assert_called_once_with(456)

    def test_server_bad_security_closes_without_accept(self):
        api = self.api(); api.process_sid.return_value = winpipe.SYSTEM_SID
        api.CreateNamedPipeW.return_value=456
        api.authenticate_pipe.side_effect=AdmissionError('bad ACL')
        with patch.object(winpipe,'_Api',return_value=api), self.assertRaises(AdmissionError):
            with winpipe.listen(SID): self.fail('unauthenticated server')
        api.ConnectNamedPipe.assert_not_called()
        api.CloseHandle.assert_called_once_with(456)

    def test_stream_expired_no_native_io(self):
        api=self.api(); stream=winpipe._Stream(api,123,0)
        with self.assertRaises(TimeoutError): stream.recv(1)
        with self.assertRaises(TimeoutError): stream.sendall(b'x')
        api.ReadFile.assert_not_called(); api.WriteFile.assert_not_called()

    def test_peer_checked_for_each_read(self):
        api = self.api(); api.peer_sid.side_effect = [SID, OTHER]
        def read(_handle, buf, n, count, _overlap):
            C.memmove(buf,b'x',1); count._obj.value=1; return 1
        api.ReadFile.side_effect = read
        stream = winpipe._Stream(api, 123, winpipe._deadline(1), peer_sid=SID)
        self.assertEqual(stream.recv(1),b'x')
        with self.assertRaises(AdmissionError): stream.recv(1)
        self.assertEqual(api.peer_sid.call_count,2)

    def test_partial_writes(self):
        api = self.api(); sent = bytearray()
        def write(_handle, buf, n, count, _overlap):
            sent.extend(buf.raw[:1]); count._obj.value=1; return 1
        api.WriteFile.side_effect = write
        stream = winpipe._Stream(api,123,winpipe._deadline(1))
        stream.sendall(b'abc'); self.assertEqual(sent,b'abc')

    def test_invalid_input_never_connects(self):
        with patch.object(winpipe,'connect') as connect:
            for kw in ({'client_sid':OTHER,'digest':'bad'}, {'client_sid':'bad','digest':'a'*64},
                       {'client_sid':SID,'digest':'a'*64,'exercise_review':1}):
                with self.assertRaises(AdmissionError): windows_review.inspect(**kw)
            connect.assert_not_called()


class StatusLifecycleTests(unittest.TestCase):
    def test_bounded_sessions_and_fresh_listener(self):
        stop = threading.Event()
        with patch.object(windows_review, 'serve_once', return_value='READY_FOR_REVIEW') as serve:
            self.assertEqual(windows_review.serve_status_sessions(make_plan(), client_sid=SID,
                max_sessions=2, stop_event=stop), (2, 'LIMIT_REACHED'))
        self.assertEqual(serve.call_count, 2)
        for call in serve.call_args_list:
            self.assertIs(call.kwargs['status_only'], True)
            self.assertIs(call.kwargs['stop_event'], stop)

    def test_refused_session_never_reopens(self):
        stop = threading.Event()
        with patch.object(windows_review, 'serve_once', side_effect=AdmissionError('refused')) as serve:
            with self.assertRaises(AdmissionError):
                windows_review.serve_status_sessions(make_plan(), client_sid=SID,
                    max_sessions=2, stop_event=stop)
        serve.assert_called_once()

    def test_cooperative_stop_distinct_from_completion(self):
        stop = threading.Event()
        def stopped(*args, **kwargs):
            stop.set()
            raise winpipe.PipeStopped('stopped')
        with patch.object(windows_review, 'serve_once', side_effect=stopped) as serve:
            self.assertEqual(windows_review.serve_status_sessions(make_plan(), client_sid=SID,
                max_sessions=2, stop_event=stop), (0, 'STOPPED'))
            self.assertEqual(windows_review.serve_status_sessions(make_plan(), client_sid=SID,
                max_sessions=2, stop_event=stop), (0, 'STOPPED'))
        serve.assert_called_once()

    def test_invalid_bounds_never_open(self):
        with patch.object(windows_review, 'serve_once') as serve:
            for n, event in ((0, threading.Event()), (17, threading.Event()), (True, threading.Event()), (1, None)):
                with self.assertRaises(AdmissionError):
                    windows_review.serve_status_sessions(make_plan(), client_sid=SID,
                        max_sessions=n, stop_event=event)
        serve.assert_not_called()

    def test_idle_listener_stop_closes_exact_handle(self):
        stop = threading.Event()
        api = Mock()
        api.process_sid.return_value = winpipe.SYSTEM_SID
        api.CreateNamedPipeW.return_value = 456
        api.checked_handle.side_effect = lambda x: x
        def poll(*args):
            stop.set()
            return False
        api.ConnectNamedPipe.side_effect = poll
        with patch.object(winpipe, '_Api', return_value=api), \
             patch.object(C, 'get_last_error', return_value=536, create=True):
            with self.assertRaises(winpipe.PipeStopped):
                with winpipe.listen(SID, stop_event=stop): self.fail('unexpected client')
        api.CloseHandle.assert_called_once_with(456)

    def test_stopped_session_never_reads_or_writes(self):
        stop = threading.Event()
        stop.set()
        api = Mock()
        stream = winpipe._Stream(api, 123, winpipe._deadline(1), stop_event=stop)
        with self.assertRaises(winpipe.PipeStopped): stream.recv(1)
        with self.assertRaises(winpipe.PipeStopped): stream.sendall(b'x')
        api.ReadFile.assert_not_called()
        api.WriteFile.assert_not_called()


class PersistentStatusTests(unittest.TestCase):
    def test_idle_without_stop_refused_before_native_open(self):
        with patch.object(winpipe, '_Api') as api:
            with self.assertRaises(AdmissionError):
                with winpipe.listen(SID, accept_timeout=None):
                    self.fail('unexpected client')
            api.assert_not_called()

    def test_idle_requires_status_only(self):
        with patch.object(winpipe, 'listen') as listen:
            with self.assertRaises(AdmissionError):
                windows_review.serve_once(make_plan(), client_sid=SID,
                    accept_timeout=None, stop_event=threading.Event())
            listen.assert_not_called()

    def test_persistent_status_stops_after_completed_exchange(self):
        stop = threading.Event()
        def stopped(*args, **kwargs):
            stop.set()
            raise winpipe.PipeStopped('stopped')
        with patch.object(windows_review, 'serve_once',
                           ) as serve:
            # Use a callable side effect for the second exchange.
            def sequence(*args, **kwargs):
                if serve.call_count == 1:
                    return 'READY_FOR_REVIEW'
                return stopped()
            serve.side_effect = sequence
            self.assertEqual(windows_review.serve_status_service(make_plan(),
                client_sid=SID, stop_event=stop), 'STOPPED')
        self.assertEqual(serve.call_count, 2)
        self.assertTrue(all(c.kwargs['accept_timeout'] is None and
                            c.kwargs['status_only'] for c in serve.call_args_list))

    def test_persistent_status_never_retries_refused_or_timed_out_client(self):
        for exc in (AdmissionError('refused'), TimeoutError('client deadline')):
            with patch.object(windows_review, 'serve_once', side_effect=exc) as serve:
                with self.assertRaises(type(exc)):
                    windows_review.serve_status_service(make_plan(), client_sid=SID,
                        stop_event=threading.Event())
                serve.assert_called_once()

    def test_persistent_idle_native_handle_closed_on_stop(self):
        stop = threading.Event()
        api = Mock()
        api.process_sid.return_value = winpipe.SYSTEM_SID
        api.CreateNamedPipeW.return_value = 456
        api.checked_handle.side_effect = lambda x: x
        def poll(*args):
            stop.set()
            return False
        api.ConnectNamedPipe.side_effect = poll
        with patch.object(winpipe, '_Api', return_value=api), \
             patch.object(C, 'get_last_error', return_value=536, create=True):
            with self.assertRaises(winpipe.PipeStopped):
                with winpipe.listen(SID, accept_timeout=None, stop_event=stop):
                    self.fail('unexpected client')
        api.CloseHandle.assert_called_once_with(456)


class ProtocolTests(unittest.TestCase):
    def exchange(self, fn, *, expected_errors=(), status_only=False):
        gen = ReviewGeneration(make_plan(), client_uid=0)
        a,b = socket.socketpair(); a.settimeout(2); b.settimeout(2)
        errors = []
        def server():
            with b:
                try: windows_review._serve_authenticated(b,gen,status_only=status_only)
                except Exception as e: errors.append(e)
        t=threading.Thread(target=server); t.start()
        try:
            with a: result=fn(a,gen)
        finally:
            t.join(3)
        self.assertFalse(t.is_alive())
        self.assertEqual(tuple(type(e) for e in errors),expected_errors)
        return result,gen.state

    def test_status(self):
        result,state=self.exchange(lambda s,g:windows_review._client_exchange(s,g.digest,False))
        self.assertEqual((result.state,state),('READY_FOR_REVIEW','READY_FOR_REVIEW'))
        self.assertIsNone(result.challenge)

    def test_status_only_real_stream(self):
        from nyx_sentinel import windows_status
        @contextmanager
        def connect(_sid, *, timeout):
            yield client_stream
        def client(s,g):
            nonlocal client_stream
            client_stream = s
            with patch.object(winpipe,'connect',side_effect=connect):
                return windows_status.inspect_status(windows_status.WindowsStatusEndpoint(SID,g.digest))
        client_stream = None
        result,state=self.exchange(client,status_only=True)
        self.assertEqual((result.state,state),('READY_FOR_REVIEW','READY_FOR_REVIEW'))
        self.assertIsNone(result.challenge)

    def test_status_only_refuses_non_status_before_response(self):
        for req in ({'op':'cancel'}, {'op':'review','digest':'a'*64,'challenge':'b'*64},
                    {'op':'activate'}, {'op':'status','extra':True}):
            def client(s,g):
                write_frame(s,req)
                self.assertEqual(s.recv(1),b'')
            with self.subTest(req=req):
                _,state=self.exchange(client,status_only=True,expected_errors=(AdmissionError,))
                self.assertEqual(state,'READY_FOR_REVIEW')

    def test_status_only_refuses_empty_session(self):
        def client(s,g):
            s.shutdown(socket.SHUT_WR)
            self.assertEqual(s.recv(1), b'')
        _,state=self.exchange(client,status_only=True,expected_errors=(AdmissionError,))
        self.assertEqual(state,'READY_FOR_REVIEW')

    def test_status_only_cli_sanitizes_failure(self):
        import io
        with patch.object(windows_review.sys,'platform','win32'), \
             patch.object(windows_review,'load_approved_plan',side_effect=OSError('private fixture path')), \
             patch.object(windows_review.sys,'stderr',new_callable=io.StringIO) as stderr:
            self.assertEqual(windows_review.main(['serve-status-once','--client-sid',SID,
                                                 '--digest','a'*64,'--plan','approved.json']),2)
            self.assertEqual(stderr.getvalue(),'Windows review STOP: OSError\n')

    def test_status_only_refuses_second_request(self):
        import json
        def client(s,g):
            write_frame(s,{'op':'status'})
            self.assertEqual(json.loads(read_frame(s))['state'],'READY_FOR_REVIEW')
            s.sendall(b'x')
            self.assertEqual(s.recv(1),b'')
        _,state=self.exchange(client,status_only=True,expected_errors=(AdmissionError,))
        self.assertEqual(state,'READY_FOR_REVIEW')

    def test_status_server_cli_routes_explicit_mode(self):
        with patch.object(windows_review.sys,'platform','win32'), \
             patch.object(windows_review,'load_approved_plan',return_value=make_plan()), \
             patch.object(windows_review,'serve_once',return_value='READY_FOR_REVIEW') as serve, \
             patch('builtins.print'):
            self.assertEqual(windows_review.main(['serve-status-once','--client-sid',SID,
                                                 '--digest','a'*64,'--plan','approved.json']),0)
            self.assertIs(serve.call_args.kwargs['status_only'],True)

    def test_review_cancel(self):
        result,state=self.exchange(lambda s,g:windows_review._client_exchange(s,g.digest,True))
        self.assertEqual((result.state,state),('CANCELLED','CANCELLED'))

    def test_wrong_digest(self):
        def client(s,g):
            with self.assertRaises(AdmissionError): windows_review._client_exchange(s,'f'*64,True)
        _,state=self.exchange(client)
        self.assertEqual(state,'READY_FOR_REVIEW')

    def test_no_activate(self):
        def client(s,g):
            write_frame(s,{'op':'activate'})
            self.assertEqual(s.recv(1),b'')
        _,state=self.exchange(client,expected_errors=(AdmissionError,))
        self.assertEqual(state,'READY_FOR_REVIEW')

    def test_truncated_request(self):
        def client(s,g): s.sendall(b'\x00\x00'); s.shutdown(socket.SHUT_WR)
        self.exchange(client,expected_errors=(AdmissionError,))

    def test_disconnect_cancels_review(self):
        import json
        def client(s,g):
            write_frame(s,{'op':'status'}); status=json.loads(read_frame(s))
            write_frame(s,{'op':'review','digest':g.digest,'challenge':status['challenge']})
            self.assertEqual(json.loads(read_frame(s))['state'],'REVIEWED_INACTIVE')
        _,state=self.exchange(client)
        self.assertEqual(state,'CANCELLED')

    def test_cross_generation_replay(self):
        gen=ReviewGeneration(make_plan(),client_uid=0); stale=gen.open(0);gen.close(stale)
        def client(s,g):
            write_frame(s,{'op':'review','digest':g.digest,'challenge':stale}); self.assertEqual(s.recv(1),b'')
        _,state=self.exchange(client,expected_errors=(AdmissionError,))
        self.assertEqual(state,'READY_FOR_REVIEW')


if __name__ == '__main__': unittest.main()
