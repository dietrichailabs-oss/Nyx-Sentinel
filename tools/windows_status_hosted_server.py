"""Non-distributable native SCM fixture: synthetic status only, no WFP."""
import sys
import ctypes as C
from ctypes import wintypes as W
from ipaddress import ip_network

from nyx_sentinel import enforcement, ranges, windows_review, winpipe, windows_scm


def run_fixture(sid, stop):
    """Two genuine status sessions, then wait for SCM STOP on a fresh listener."""
    phase = 'plan'
    try:
        network = ip_network('8.8.8.0/24')
        plan = enforcement.build_plan(
            [ranges.RangeRecord(int(network.network_address), int(network.broadcast_address), 4)],
            essential=('1.1.1.1/32',), lease_seconds=5)
        phase = 'exchange'
        result = windows_review.serve_status_sessions(plan, client_sid=sid, max_sessions=2,
                                                       stop_event=stop, accept_timeout=30,
                                                       session_timeout=2)
        if result != (2, 'LIMIT_REACHED') or stop.is_set():
            return 16
        wait_pipe = C.WinDLL('kernel32', use_last_error=True).WaitNamedPipeW
        wait_pipe.argtypes = [W.LPCWSTR, W.DWORD]
        wait_pipe.restype = W.BOOL
        if wait_pipe(winpipe.PIPE_NAME, 50) or C.get_last_error() != 2:
            return 16
        result = windows_review.serve_status_sessions(plan, client_sid=sid, max_sessions=1,
                                                       stop_event=stop, accept_timeout=30)
        if result != (0, 'STOPPED') or not stop.is_set():
            return 16
        if wait_pipe(winpipe.PIPE_NAME, 50) or C.get_last_error() != 2:
            return 16
        return 0
    except Exception as exc:
        if phase == 'plan':
            return 11
        if isinstance(exc, winpipe.AdmissionError):
            return 12
        if isinstance(exc, TimeoutError):
            return 13
        if isinstance(exc, PermissionError):
            return 14
        if isinstance(exc, OSError):
            return 15
        return 16


def main():
    if sys.platform != 'win32' or not getattr(sys, 'frozen', False) or len(sys.argv) != 4 or sys.argv[1] != '--scm':
        return 2
    try:
        if winpipe._Api().process_sid() != winpipe.SYSTEM_SID:
            return 10
        sid = winpipe.account_sid(sys.argv[3])
        return windows_scm.run_status_service(sys.argv[2], lambda stop: run_fixture(sid, stop))
    except Exception:
        return 16


if __name__ == '__main__':
    raise SystemExit(main())
