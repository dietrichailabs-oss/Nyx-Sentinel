"""Non-distributable hosted fixture: synthetic status only, no service installation."""
import sys
import ctypes as C
from ctypes import wintypes as W
import time
from threading import Event, Thread
from ipaddress import ip_network

from nyx_sentinel import enforcement, ranges, windows_review, winpipe


def main():
    if sys.platform != 'win32' or not getattr(sys, 'frozen', False) or len(sys.argv) != 2:
        return 2
    phase = 'identity'
    try:
        # No plan path, network input, service install, review, cancel or activation.
        if winpipe._Api().process_sid() != winpipe.SYSTEM_SID:
            return 10
        sid = winpipe.account_sid(sys.argv[1])
        phase = 'plan'
        network = ip_network('8.8.8.0/24')
        plan = enforcement.build_plan(
            [ranges.RangeRecord(int(network.network_address), int(network.broadcast_address), 4)],
            essential=('1.1.1.1/32',), lease_seconds=5)
        phase = 'exchange'
        stop = Event()
        result = windows_review.serve_status_sessions(plan, client_sid=sid, max_sessions=2,
                                                       stop_event=stop, accept_timeout=30,
                                                       session_timeout=2)
        if result != (2, 'LIMIT_REACHED'):
            return 16
        # Require a real available third native pipe before signalling stop.
        # WaitNamedPipeW does not open a client handle or send a request.
        wait_pipe = C.WinDLL('kernel32', use_last_error=True).WaitNamedPipeW
        wait_pipe.argtypes = [W.LPCWSTR, W.DWORD]
        wait_pipe.restype = W.BOOL
        # A completed session must leave no instance before a new listener
        # can be opened. Check absence independently of the subsequent stop.
        if wait_pipe(winpipe.PIPE_NAME, 50) or C.get_last_error() != 2:
            return 16
        outcomes = []
        def idle_listener():
            try:
                outcomes.append(windows_review.serve_status_sessions(
                    plan, client_sid=sid, max_sessions=1,
                    stop_event=stop, accept_timeout=10))
            except Exception:
                outcomes.append('REFUSED')
        worker = Thread(target=idle_listener)
        worker.start()
        available = False
        try:
            end = time.monotonic() + 5
            while time.monotonic() < end and worker.is_alive():
                if wait_pipe(winpipe.PIPE_NAME, 50):
                    available = True
                    break
                if C.get_last_error() not in (2, 121):
                    break
                time.sleep(0.01)
        finally:
            stop.set()
            worker.join(12)
        if not available or worker.is_alive() or outcomes != [(0, 'STOPPED')]:
            return 16
        # The same exact name must now be absent, not merely busy.
        if wait_pipe(winpipe.PIPE_NAME, 50) or C.get_last_error() != 2:
            return 16
        return 0
    except Exception as exc:
        # Bounded exit categories only; no raw privileged-process diagnostics.
        if phase == 'identity':
            return 10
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


if __name__ == '__main__':
    raise SystemExit(main())
