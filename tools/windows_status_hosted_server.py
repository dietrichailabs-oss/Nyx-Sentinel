"""Non-distributable hosted fixture: synthetic status only, no service installation."""
import sys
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
        state = windows_review.serve_once(plan, client_sid=sid, accept_timeout=30,
                                          session_timeout=2, status_only=True)
        return 0 if state == 'READY_FOR_REVIEW' else 16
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
