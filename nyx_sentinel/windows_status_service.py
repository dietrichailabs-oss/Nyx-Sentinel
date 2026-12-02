"""Frozen Windows status-only SCM entry point; no installer or WFP activation.

A separately provisioned protected executable and approved plan are required.
The hosted fixture uses the same worker but a distinct, explicitly selected
fixture identity. Neither mode accepts arbitrary service names or paths.
"""
from __future__ import annotations

import ctypes as C
from ctypes import wintypes as W
from pathlib import Path
import re
import sys

from . import windows_plan_custody, windows_review, winpipe, windows_scm


def validate_entry(name, executable, sid, digest, *, production):
    if not windows_scm.valid_service_name(name, production=production):
        raise ValueError('service identity refused')
    expected_root = 'NyxSentinel' if production else name
    expected_exe = 'NyxSentinelStatus.exe' if production else 'NyxSentinelStatusFixture.exe'
    if executable.parent.name != expected_root or executable.name != expected_exe:
        raise ValueError('service executable identity refused')
    sid = winpipe.account_sid(sid)
    if type(digest) is not str or not re.fullmatch('[a-f0-9]{64}', digest):
        raise ValueError('explicit approved digest required')
    return sid


def prepare_worker(root, sid, digest):
    plan = windows_plan_custody.load_protected_plan(root, digest)
    return lambda stop: run_worker(plan, sid, stop)


def run_worker(plan, sid, stop):
    try:
        result = windows_review.serve_status_service(plan, client_sid=sid, stop_event=stop)
        if result != 'STOPPED' or not stop.is_set():
            return 16
        wait_pipe = C.WinDLL('kernel32', use_last_error=True).WaitNamedPipeW
        wait_pipe.argtypes = [W.LPCWSTR, W.DWORD]
        wait_pipe.restype = W.BOOL
        if wait_pipe(winpipe.PIPE_NAME, 50) or C.get_last_error() != 2:
            return 16
        return 0
    except winpipe.AdmissionError:
        return 12
    except TimeoutError:
        return 13
    except PermissionError:
        return 14
    except OSError:
        return 15
    except Exception:
        return 16


def main(*, production=True):
    if (sys.platform != 'win32' or not getattr(sys, 'frozen', False)
            or len(sys.argv) != 5 or sys.argv[1] not in ('--scm', '--check-plan')):
        return 2
    try:
        executable = Path(sys.executable)
        name, sid, digest = sys.argv[2:]
        if sys.argv[1] == '--check-plan':
            if not production:
                return 2
            validate_entry(name, executable, sid, digest, production=True)
            windows_plan_custody.check_provisioned_plan(executable.parent, digest)
            return 0
        if winpipe._Api().process_sid() != winpipe.SYSTEM_SID:
            return 10
        sid = validate_entry(name, executable, sid, digest, production=production)
        return windows_scm.run_status_service(
            name, lambda: prepare_worker(executable.parent, sid, digest), production=production)
    except Exception:
        return 16


if __name__ == '__main__':
    raise SystemExit(main())
