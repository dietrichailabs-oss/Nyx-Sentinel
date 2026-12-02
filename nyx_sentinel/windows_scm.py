"""Native own-process SCM adapter for a bounded, inactive status worker.

No installation, automatic restart, firewall or policy mutation. The caller
must provision the separately protected service executable and approved plan.
"""
from __future__ import annotations
import ctypes as C
from ctypes import wintypes as W
import re
import sys
from threading import Event, Lock

START_PENDING, STOP_PENDING, RUNNING, STOPPED = 2, 3, 4, 1
STOP_CONTROL, INTERROGATE = 1, 4
SERVICE_SPECIFIC_ERROR = 1066


def status_fields(state, code=0):
    """SERVICE_STATUS values; never accept controls during pending states."""
    if state not in (START_PENDING, STOP_PENDING, RUNNING, STOPPED):
        raise ValueError('invalid SCM state')
    if type(code) is not int or not 0 <= code <= 255 or (code and state != STOPPED):
        raise ValueError('invalid SCM exit category')
    pending = state in (START_PENDING, STOP_PENDING)
    return (0x10, state, int(state == RUNNING), SERVICE_SPECIFIC_ERROR if code else 0,
            code, int(pending), 10000 if pending else 0)


def valid_service_name(name, *, production=False):
    if type(name) is not str or type(production) is not bool:
        return False
    if production:
        return name == 'NyxSentinelStatus'
    return re.fullmatch(r'NyxSentinelStatusFixture_[0-9a-f]{32}', name) is not None


def run_status_service(name, prepare, *, production=False):
    """Dispatch an explicitly named own-process service; STOP signals the worker.

    Prepare admits the protected plan before RUNNING and returns the worker.
    The worker returns a bounded result category only after closing its native
    resources. A nonzero result or failed status publication is never success.
    """
    if (sys.platform != 'win32' or type(production) is not bool or
            not valid_service_name(name, production=production) or not callable(prepare)):
        raise ValueError('explicit native status service required')
    advapi = C.WinDLL('advapi32', use_last_error=True)
    main_type = C.WINFUNCTYPE(None, W.DWORD, C.POINTER(W.LPWSTR))
    handler_type = C.WINFUNCTYPE(W.DWORD, W.DWORD, W.DWORD, C.c_void_p, C.c_void_p)

    class Status(C.Structure):
        _fields_ = [(key, W.DWORD) for key in ('service_type', 'state', 'controls',
                    'win32_exit', 'specific_exit', 'checkpoint', 'wait_hint')]

    class Entry(C.Structure):
        _fields_ = [('name', W.LPWSTR), ('main', main_type)]

    register = advapi.RegisterServiceCtrlHandlerExW
    register.argtypes = [W.LPCWSTR, handler_type, C.c_void_p]
    register.restype = W.HANDLE
    publish = advapi.SetServiceStatus
    publish.argtypes = [W.HANDLE, C.POINTER(Status)]
    publish.restype = W.BOOL
    dispatch = advapi.StartServiceCtrlDispatcherW
    dispatch.argtypes = [C.POINTER(Entry)]
    dispatch.restype = W.BOOL

    stop, lock = Event(), Lock()
    handle = None
    state = None
    failed = False
    result = 16

    def report(next_state, code=0):
        nonlocal state
        if not publish(handle, C.byref(Status(*status_fields(next_state, code)))):
            raise C.WinError(C.get_last_error())
        state = next_state

    @handler_type
    def handler(control, _event_type, _event_data, _context):
        nonlocal failed
        if control == INTERROGATE:
            return 0
        if control != STOP_CONTROL:
            return 120  # ERROR_CALL_NOT_IMPLEMENTED
        with lock:
            if state == STOP_PENDING:
                return 0
            if state != RUNNING:
                return 1061  # ERROR_SERVICE_CANNOT_ACCEPT_CTRL
            try:
                report(STOP_PENDING)
            except Exception:
                failed = True
                stop.set()
                return 1064  # ERROR_EXCEPTION_IN_SERVICE
            stop.set()
        return 0

    @main_type
    def service_main(argc, argv):
        nonlocal handle, result, failed
        handle = register(name, handler, None)
        if not handle:
            return
        try:
            with lock:
                report(START_PENDING)
                if argc != 1 or not argv or argv[0].casefold() != name.casefold():
                    raise ValueError('unexpected SCM arguments')
            # The protected plan must be admitted before reporting RUNNING.
            # No client pipe is opened by prepare().
            try:
                worker = prepare()
                if not callable(worker):
                    raise ValueError('invalid status worker')
            except Exception:
                result = 11
                return
            with lock:
                report(RUNNING)
            code = worker(stop)
            if type(code) is not int or not 0 <= code <= 255:
                code = 16
            with lock:
                result = 16 if failed or (code == 0 and not stop.is_set()) else code
        except Exception:
            result = 16
        finally:
            # Final publication only after worker resources have been closed.
            with lock:
                try:
                    report(STOPPED, result)
                except Exception:
                    result = 16

    table = (Entry * 2)(Entry(name, service_main), Entry(None, main_type()))
    if not dispatch(table):
        raise C.WinError(C.get_last_error())
    return result
