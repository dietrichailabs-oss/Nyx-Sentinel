"""Non-distributable native SCM fixture: synthetic status only, no WFP."""
import sys
import ctypes as C
from ctypes import wintypes as W
from pathlib import Path

from nyx_sentinel import windows_plan_custody, windows_review, winpipe, windows_scm


def run_fixture(sid, digest, stop):
    """Serve authenticated status until SCM STOP, using a protected plan."""
    phase = 'plan'
    try:
        plan = windows_plan_custody.load_protected_plan(Path(sys.executable).parent, digest)
        phase = 'exchange'
        result = windows_review.serve_status_service(plan, client_sid=sid, stop_event=stop)
        if result != 'STOPPED' or not stop.is_set():
            return 16
        wait_pipe = C.WinDLL('kernel32', use_last_error=True).WaitNamedPipeW
        wait_pipe.argtypes = [W.LPCWSTR, W.DWORD]
        wait_pipe.restype = W.BOOL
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
    if sys.platform != 'win32' or not getattr(sys, 'frozen', False) or len(sys.argv) != 5 or sys.argv[1] != '--scm':
        return 2
    try:
        if winpipe._Api().process_sid() != winpipe.SYSTEM_SID:
            return 10
        sid = winpipe.account_sid(sys.argv[3])
        return windows_scm.run_status_service(sys.argv[2], lambda stop: run_fixture(sid, sys.argv[4], stop))
    except Exception:
        return 16


if __name__ == '__main__':
    raise SystemExit(main())
