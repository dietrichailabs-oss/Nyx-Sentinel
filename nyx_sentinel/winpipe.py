"""Windows local named-pipe review trial. Native execution is not yet verified.

Fixed endpoint, SYSTEM-owned protected exact DACL, one instance, no remote
clients, individual access rights, and per-read client token identity. Uses
short bounded synchronous PIPE_NOWAIT polling for this single-client lab only;
not a production asynchronous service. No WFP calls, elevation or installation.
"""
from __future__ import annotations
import ctypes as C
from ctypes import wintypes as W
import os
import re
import time
from threading import Event
from contextlib import contextmanager
from .review_wire import AdmissionError, MAX_MESSAGE

PIPE_NAME = r'\\.\pipe\DietrichAI.NyxSentinel.Review.v1'
COUNTRY_LAB_PIPE = r'\\.\pipe\DietrichAI.NyxSentinel.CountryLab.v1'


def _pipe_name(country_lab):
    if type(country_lab) is not bool:
        raise AdmissionError('invalid fixed endpoint selector')
    return COUNTRY_LAB_PIPE if country_lab else PIPE_NAME


SYSTEM_SID = 'S-1-5-18'
# READ_CONTROL | SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES
# | READ_DATA | WRITE_DATA. Win32 CreateFileW can request READ_ATTRIBUTES
# implicitly even with individual access rights. Keep the exact account ACL;
# never grant FILE_APPEND_DATA / FILE_CREATE_PIPE_INSTANCE (4), generic write,
# extended-attribute writes, WRITE_DAC or WRITE_OWNER.
CLIENT_ACCESS = 0x120183
SYSTEM_ACCESS = 0x1F01FF
MAX_IO = MAX_MESSAGE + 4
INVALID_HANDLE = C.c_void_p(-1).value


# Fixed refusal categories distinguish access failures without exposing a native
# path, SID, descriptor, response body or raw system message to the desktop.
class PipeStopped(AdmissionError):
    """Cooperative stop of a dedicated status listener; never a success receipt."""


def _check_stop(stop_event):
    if stop_event is not None:
        if not isinstance(stop_event, Event):
            raise AdmissionError('invalid Windows listener stop event')
        if stop_event.is_set():
            raise PipeStopped('Windows status listener stopped')


class PipeOpenPermissionError(PermissionError):
    pass

class PipeAclPermissionError(PermissionError):
    pass

class PipeModePermissionError(PermissionError):
    pass

class PipeReadPermissionError(PermissionError):
    pass

class PipeWritePermissionError(PermissionError):
    pass


def _permission_call(kind, operation, *args):
    try:
        return operation(*args)
    except PermissionError:
        raise kind('Windows pipe access refused') from None


def account_sid(sid):
    # Limit this prototype to ordinary local/domain and Entra user SID shapes.
    # Exact TokenUser comparison is still required; syntax is not authorization.
    if type(sid) is not str or not re.fullmatch(r'S-1-(?:5-21|12-1)(?:-(?:0|[1-9][0-9]{0,9})){4}', sid):
        raise AdmissionError('explicit canonical Windows account SID required')
    if any(int(x) > 0xffffffff for x in sid.split('-')[4:]):
        raise AdmissionError('invalid SID subauthority')
    return sid


def pipe_sddl(sid):
    return f'O:SYG:SYD:P(A;;0x{SYSTEM_ACCESS:x};;;SY)(A;;0x{CLIENT_ACCESS:x};;;{account_sid(sid)})'


def verify_pipe_acl(owner, protected, aces, sid):
    expected = [(0, 0, SYSTEM_ACCESS, SYSTEM_SID), (0, 0, CLIENT_ACCESS, account_sid(sid))]
    if owner != SYSTEM_SID or protected is not True or list(aces) != expected:
        raise AdmissionError('unexpected pipe owner or access policy')


def _deadline(seconds, maximum=30):
    if type(seconds) not in (int, float) or not 0 < seconds <= maximum:
        raise AdmissionError('invalid Windows pipe deadline')
    return time.monotonic() + seconds


def _remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError('Windows pipe deadline exceeded')
    return left


def _pause(deadline):
    time.sleep(min(0.01, _remaining(deadline)))


class _SecurityAttributes(C.Structure):
    _fields_ = [('nLength', W.DWORD), ('lpSecurityDescriptor', C.c_void_p), ('bInheritHandle', W.BOOL)]


class _AclSize(C.Structure):
    _fields_ = [('count', W.DWORD), ('used', W.DWORD), ('free', W.DWORD)]


class _Api:
    def __init__(self):
        if os.name != 'nt':
            raise AdmissionError('native Windows named-pipe APIs unavailable')
        k, a = C.WinDLL('kernel32', use_last_error=True), C.WinDLL('advapi32', use_last_error=True)
        H, D, B, P, S = W.HANDLE, W.DWORD, W.BOOL, C.c_void_p, W.LPCWSTR
        PD, PP = C.POINTER(D), C.POINTER(P)
        def bind(lib, name, result, *args):
            fn = getattr(lib, name); fn.restype = result; fn.argtypes = args
            setattr(self, name, fn)
        bind(k, 'CloseHandle', B, H)
        bind(k, 'LocalFree', P, P)
        bind(k, 'GetCurrentProcess', H)
        bind(k, 'GetCurrentThread', H)
        bind(k, 'CreateNamedPipeW', H, S, D, D, D, D, D, D, C.POINTER(_SecurityAttributes))
        bind(k, 'CreateFileW', H, S, D, D, P, D, D, H)
        bind(k, 'ConnectNamedPipe', B, H, P)
        bind(k, 'SetNamedPipeHandleState', B, H, PD, PD, PD)
        bind(k, 'ReadFile', B, H, P, D, PD, P)
        bind(k, 'WriteFile', B, H, P, D, PD, P)
        bind(a, 'ConvertStringSecurityDescriptorToSecurityDescriptorW', B, S, D, PP, PD)
        bind(a, 'ConvertSidToStringSidW', B, P, PP)
        bind(a, 'GetSecurityInfo', D, H, D, D, PP, PP, PP, PP, PP)
        bind(a, 'GetSecurityDescriptorControl', B, P, C.POINTER(W.WORD), PD)
        bind(a, 'GetAclInformation', B, P, P, D, D)
        bind(a, 'GetAce', B, P, D, PP)
        bind(a, 'OpenProcessToken', B, H, D, C.POINTER(H))
        bind(a, 'OpenThreadToken', B, H, D, B, C.POINTER(H))
        bind(a, 'GetTokenInformation', B, H, D, P, D, PD)
        bind(a, 'ImpersonateNamedPipeClient', B, H)
        bind(a, 'RevertToSelf', B)

    @staticmethod
    def check(result):
        if not result:
            raise C.WinError(C.get_last_error())

    @staticmethod
    def checked_handle(handle):
        if handle in (None, 0, INVALID_HANDLE):
            raise C.WinError(C.get_last_error())
        return handle

    def sid_text(self, ptr):
        if not ptr:
            raise AdmissionError('missing security identity')
        out = C.c_void_p()
        self.check(self.ConvertSidToStringSidW(ptr, C.byref(out)))
        try:
            return C.wstring_at(out)
        finally:
            self.LocalFree(out)

    def token_sid(self, handle):
        length = W.DWORD()
        result = self.GetTokenInformation(handle, 1, None, 0, C.byref(length)) # TokenUser
        if result or C.get_last_error() != 122 or not 0 < length.value <= 65536:
            raise AdmissionError('invalid token information size')
        buf = C.create_string_buffer(length.value)
        self.check(self.GetTokenInformation(handle, 1, buf, length.value, C.byref(length)))
        return self.sid_text(C.cast(buf, C.POINTER(C.c_void_p))[0])

    def process_sid(self):
        token = W.HANDLE()
        self.check(self.OpenProcessToken(self.GetCurrentProcess(), 8, C.byref(token)))
        try:
            return self.token_sid(token)
        finally:
            self.CloseHandle(token)

    def peer_sid(self, pipe):
        # Identify the token attached to the last successful read. Do not do
        # any filesystem work, response writes or other requests impersonated.
        self.check(self.ImpersonateNamedPipeClient(pipe))
        try:
            token = W.HANDLE()
            self.check(self.OpenThreadToken(self.GetCurrentThread(), 8, True, C.byref(token)))
            try:
                return self.token_sid(token)
            finally:
                self.CloseHandle(token)
        finally:
            if not self.RevertToSelf():
                # A failure to revert must terminate the dedicated lab process.
                os._exit(70)

    def authenticate_pipe(self, handle, sid):
        owner, dacl, sd = C.c_void_p(), C.c_void_p(), C.c_void_p()
        error = self.GetSecurityInfo(handle, 6, 5, C.byref(owner), None, C.byref(dacl), None, C.byref(sd))
        if error:
            raise C.WinError(error)
        try:
            if not owner.value or not dacl.value or not sd.value:
                raise AdmissionError('missing pipe security descriptor')
            control, rev = W.WORD(), W.DWORD()
            self.check(self.GetSecurityDescriptorControl(sd, C.byref(control), C.byref(rev)))
            size = _AclSize()
            self.check(self.GetAclInformation(dacl, C.byref(size), C.sizeof(size), 2))
            if size.count != 2:
                raise AdmissionError('unexpected pipe ACE count')
            aces = []
            for i in range(size.count):
                ptr = C.c_void_p()
                self.check(self.GetAce(dacl, i, C.byref(ptr)))
                header = C.string_at(ptr, 8)
                typ, flags = header[:2]
                if typ != 0 or flags != 0 or int.from_bytes(header[2:4], 'little') < 16:
                    raise AdmissionError('unexpected pipe ACE type')
                aces.append((typ, flags, int.from_bytes(header[4:8], 'little'), self.sid_text(ptr.value + 8)))
            verify_pipe_acl(self.sid_text(owner), (control.value & 0x1004) == 0x1004, aces, sid)
        finally:
            self.LocalFree(sd)


class _Stream:
    def __init__(self, api, handle, deadline, *, peer_sid=None, stop_event=None):
        self.api, self.handle, self.deadline, self.peer_sid = api, handle, deadline, peer_sid
        self.stop_event = stop_event

    def recv(self, n):
        if type(n) is not int or not 0 < n <= MAX_IO:
            raise AdmissionError('invalid Windows pipe read size')
        buf, count = C.create_string_buffer(n), W.DWORD()
        while True:
            _check_stop(self.stop_event)
            _remaining(self.deadline)
            if self.api.ReadFile(self.handle, buf, n, C.byref(count), None):
                if not count.value or count.value > n:
                    raise AdmissionError('invalid pipe read count')
                if self.peer_sid is not None and self.api.peer_sid(self.handle) != self.peer_sid:
                    raise AdmissionError('unauthorized Windows peer')
                return buf.raw[:count.value]
            err = C.get_last_error()
            if err in (109, 233): # broken / not connected
                return b''
            if err != 232: # no data: bounded polling
                failure = C.WinError(err)
                if isinstance(failure, PermissionError):
                    raise PipeReadPermissionError('Windows pipe read refused') from None
                raise failure
            _pause(self.deadline)

    def sendall(self, data):
        if type(data) is not bytes or not 0 < len(data) <= MAX_IO:
            raise AdmissionError('invalid Windows pipe write size')
        while data:
            _check_stop(self.stop_event)
            _remaining(self.deadline)
            count = W.DWORD()
            buf = C.create_string_buffer(data)
            _permission_call(PipeWritePermissionError, lambda: self.api.check(
                self.api.WriteFile(self.handle, buf, len(data), C.byref(count), None)))
            if count.value > len(data):
                raise AdmissionError('invalid pipe write count')
            if not count.value:
                _pause(self.deadline)
            data = data[count.value:]


@contextmanager
def listen(sid, *, accept_timeout=15, session_timeout=2, stop_event=None, country_lab=False):
    name = _pipe_name(country_lab)
    sid = account_sid(sid)
    _check_stop(stop_event)
    _deadline(session_timeout)
    if accept_timeout is None:
        if not isinstance(stop_event, Event):
            raise AdmissionError('idle listener requires cooperative stop')
    else:
        _deadline(accept_timeout)
    api = _Api()
    if api.process_sid() != SYSTEM_SID:
        raise AdmissionError('trusted SYSTEM lab launcher required; no elevation attempted')
    sd = C.c_void_p()
    api.check(api.ConvertStringSecurityDescriptorToSecurityDescriptorW(pipe_sddl(sid), 1, C.byref(sd), None))
    try:
        sa = _SecurityAttributes(C.sizeof(_SecurityAttributes), sd, False)
        # Duplex + first instance. Byte stream, NOWAIT, reject remote, max 1.
        handle = api.checked_handle(api.CreateNamedPipeW(name, 0x80003, 0x9, 1, 8192, 8192, 0, C.byref(sa)))
    finally:
        api.LocalFree(sd)
    try:
        api.authenticate_pipe(handle, sid)
        end = None if accept_timeout is None else _deadline(accept_timeout)
        while True:
            _check_stop(stop_event)
            if end is not None:
                _remaining(end)
            if not api.ConnectNamedPipe(handle, None):
                err = C.get_last_error()
                if err == 535: # ERROR_PIPE_CONNECTED
                    break
                if err != 536: # ERROR_PIPE_LISTENING
                    raise C.WinError(err)
            if end is None:
                stop_event.wait(0.01)
            else:
                _pause(end)
        _check_stop(stop_event)
        yield _Stream(api, handle, _deadline(session_timeout), peer_sid=sid, stop_event=stop_event)
    finally:
        # Do not publish a completed session or a successful client receipt
        # if the native handle release itself was not confirmed.
        if not api.CloseHandle(handle):
            raise AdmissionError('Windows pipe cleanup unconfirmed')


@contextmanager
def connect(sid, *, timeout=1.5, country_lab=False):
    name = _pipe_name(country_lab)
    sid = account_sid(sid)
    end = _deadline(timeout, 1.5)
    api = _Api()
    if api.process_sid() != sid:
        raise AdmissionError('client process account differs from approved SID')
    # OPEN_EXISTING; identification-level SQOS, static context. No generic
    # write, handle inheritance, retry, alternate server or remote pipe name.
    handle = _permission_call(PipeOpenPermissionError, lambda: api.checked_handle(
        api.CreateFileW(name, CLIENT_ACCESS, 0, None, 3, 0x110000, None)))
    try:
        _permission_call(PipeAclPermissionError, api.authenticate_pipe, handle, sid)
        mode = W.DWORD(1) # byte read mode + PIPE_NOWAIT
        _permission_call(PipeModePermissionError, lambda: api.check(
            api.SetNamedPipeHandleState(handle, C.byref(mode), None, None)))
        _remaining(end)
        yield _Stream(api, handle, end)
    finally:
        # Do not publish a completed session or a successful client receipt
        # if the native handle release itself was not confirmed.
        if not api.CloseHandle(handle):
            raise AdmissionError('Windows pipe cleanup unconfirmed')
