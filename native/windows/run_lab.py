"""Manually launched, digest-bound WFP trial. Trusted isolated Windows lab only.
Never launched by the desktop UI. No elevation, persistence or production IPC.
"""
import argparse
import ctypes
from contextlib import nullcontext
import os
from pathlib import Path
import re
import subprocess
import sys
from native.windows.inspect_crash import verified_bytes
from nyx_sentinel.windows_country_lab import COUNTRY_PEER_EXE, country_app_payload
from nyx_sentinel.lab_control import (load_approved_plan, approved_wfp_payload,
                                      classify_wfp, LabState, wfp_probe_filter_count)


def read_capture(stream):
    """Read exact worker bytes after settlement; preserve file even on rejection."""
    stream.seek(0)
    raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise RuntimeError("worker transcript exceeds evidence limit")
    return raw.decode("ascii").replace("\r\n", "\n")


def run():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('plan', type=Path)
    p.add_argument('--approve-digest', required=True)
    p.add_argument('--helper', type=Path, required=True)
    p.add_argument('--helper-sha256', required=True)
    p.add_argument('--transcript-out', type=Path, help='exclusive raw worker stdout file in trusted lab directory')
    p.add_argument('--isolated-lab', action='store_true', required=True)
    modes = p.add_mutually_exclusive_group()
    modes.add_argument('--country-app-probe', type=Path, help='experimental exact country plan scoped to a dedicated test executable')
    p.add_argument('--peer-sha256', help='independently pinned dedicated test executable SHA-256')
    modes.add_argument('--grouping-probe', type=int, choices=(1, 32), help='experimental comparison only; never qualifies enforcement')
    args = p.parse_args()
    if os.name != 'nt' or not ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError('requires a manually elevated isolated Windows lab')
    plan = load_approved_plan(args.plan, args.approve_digest)
    command_args = ['--isolated-lab']
    if args.country_app_probe is not None:
        if args.transcript_out is None or args.peer_sha256 is None:
            raise RuntimeError('scoped country experiment requires peer hash and exclusive transcript capture')
        peer = args.country_app_probe.resolve(strict=True)
        if peer.name.lower() != COUNTRY_PEER_EXE:
            raise ValueError('expected dedicated lab peer executable')
        verified_bytes(peer, args.peer_sha256, 64 * 1024 * 1024)
        expected, payload = country_app_payload(plan, args.approve_digest)
        print(f'COUNTRY_APP_PROBE_EXPECTED_FILTERS {expected}; packet equivalence NOT ESTABLISHED', flush=True)
        command_args.extend(['--country-app-probe', str(peer)])
    else:
        if args.peer_sha256 is not None:
            raise ValueError('--peer-sha256 requires --country-app-probe')
        payload = approved_wfp_payload(plan, args.approve_digest)
    if args.grouping_probe is not None:
        if args.transcript_out is None:
            raise RuntimeError('grouping experiment requires exclusive transcript capture')
        expected = wfp_probe_filter_count(plan, args.grouping_probe)
        print(f'GROUP_PROBE_EXPECTED_FILTERS {expected}; packet equivalence NOT ESTABLISHED', flush=True)
        command_args.append(f'--grouping-probe={args.grouping_probe}')
    helper = args.helper.resolve(strict=True)
    if not helper.is_file() or helper.name.lower() != 'nyx-sentinel-wfp-trial.exe':
        raise RuntimeError('expected reviewed WFP helper executable')
    # Administrator must run from a trusted, non-user-writable install directory.
    # Hash check is not a substitute for ACLs/signing or a production trust boundary.
    if not re.fullmatch('[a-f0-9]{64}', args.helper_sha256):
        raise RuntimeError('expected lowercase helper SHA-256')
    verified_bytes(helper, args.helper_sha256, 64 * 1024 * 1024)
    print(f'APPROVED_PLAN {plan.digest}; manually isolated lab only', flush=True)
    # Child writes the exact planned-key prefix directly to the new file before
    # mutation. This survives ordinary worker loss, not guaranteed host/power loss.
    # Trusted operator must ensure the destination directory is ACL-protected.
    with (args.transcript_out.open('x+b') if args.transcript_out else nullcontext(None)) as capture:
        child = subprocess.Popen([str(helper), *command_args], stdin=subprocess.PIPE,
                                 stdout=capture if capture is not None else subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                 encoding='ascii', errors='replace', cwd=str(helper.parent))
        try:
            stdout, stderr = child.communicate(payload, timeout=plan.lease_seconds + 60)
            if capture is not None:
                stdout = read_capture(capture)
        except (KeyboardInterrupt, subprocess.TimeoutExpired):
            # Terminating the owning process should close its dynamic WFP session.
            # Do not assert this happened without native verification.
            child.kill()
            try:
                stdout, stderr = child.communicate(timeout=15)
                if capture is not None:
                    stdout = read_capture(capture)
                # Preserve available planned GUIDs on STOP for manual read-only inspection.
                print(stdout, end='')
                if stderr:
                    print(stderr, end='', file=sys.stderr)
            except subprocess.TimeoutExpired:
                print('STOP_UNCONFIRMED: worker termination not settled', file=sys.stderr)
                return 2
            print('STOP_UNCONFIRMED: helper terminated; verify WFP cleanup and connectivity', file=sys.stderr)
            return 2
        if args.grouping_probe is not None or args.country_app_probe is not None:
            print(stdout, end='')
            if stderr:
                print(stderr, end='', file=sys.stderr)
            # Do not let an experimental helper transcript qualify native
            # semantics, even on a clean exit and known-key readback.
            print(f'GROUP_PROBE_UNQUALIFIED: helper exit={child.returncode}; independent packet and cleanup evidence required')
            return 2
        report = classify_wfp(plan, child.returncode, stdout, stderr)
        print(stdout, end='')
        if stderr:
            print(stderr, end='', file=sys.stderr)
        print(f'{report.state.value}: {report.detail}')
        return 0 if report.state == LabState.CLEANUP_REPORTED else 2


if __name__ == '__main__':
    try:
        raise SystemExit(run())
    except (OSError, RuntimeError, ValueError) as exc:
        print(f'STOP_UNCONFIRMED: {exc}', file=sys.stderr)
        raise SystemExit(2)
