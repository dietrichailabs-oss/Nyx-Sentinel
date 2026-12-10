"""Protected one-shot SYSTEM broker for an explicitly isolated Hyper-V test guest."""
import argparse
from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from nyx_sentinel import windows_plan_custody as custody, winpipe
from nyx_sentinel.review_wire import AdmissionError
from nyx_sentinel.windows_country_desktop import serve_session
from nyx_sentinel.windows_country_lab import COUNTRY_PEER_EXE, country_app_payload
from native.windows.inspect_crash import MAX_TRANSCRIPT, classify, extract_keys

ROOT_NAME = 'NyxSentinelCountryLab'
HELPER = 'nyx-sentinel-wfp-trial.exe'
OBSERVER = 'nyx-sentinel-wfp-inventory.exe'
GUID = r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}'


def confirmed_commit(raw, count, lease, conditions):
    """Match the exact child-owned key/ID inventory, never infer packet drops."""
    if type(raw) is not bytes or len(raw) > MAX_TRANSCRIPT:
        raise AdmissionError('invalid native transcript')
    try:
        lines = raw[:raw.rfind(b'\n')+1].decode('ascii').splitlines()
    except UnicodeError as exc:
        raise AdmissionError('native transcript not ASCII') from exc
    idx = 2 * count + 2
    if len(lines) <= idx:
        return False
    keys = extract_keys(raw, count)
    group = re.fullmatch(r'WFP_GROUP_PROBE group_size=1 conditions=([1-9][0-9]{0,4}) filters=([1-9][0-9]{0,3}) '
                         r'install_ms=\d+ readback_ms=\d+ helper_private_bytes_before=\d+ helper_private_bytes_active=\d+ '
                         r'scope=DEDICATED_TEST_APP native_packet_equivalence=NOT_ESTABLISHED', lines[count+1])
    if count != conditions or not group or int(group[1]) != conditions or int(group[2]) != count or lines[idx] != f'WFP_V2_COMMITTED {count} lease={lease}s':
        raise AdmissionError('exact app-scoped commit not confirmed')
    seen = set()
    for key, line in zip(keys.filters, lines[count+2:idx], strict=True):
        match = re.fullmatch(r'WFP_V2_FILTER_READBACK ('+GUID+r') ([1-9][0-9]{0,19})', line)
        if not match or match[1] != key or int(match[2]) >= 2**64 or match[2] in seen:
            raise AdmissionError('native filter readback mismatch')
        seen.add(match[2])
    return True


def bounded_read(path):
    with path.open('rb') as stream:
        return stream.read(MAX_TRANSCRIPT + 1)


def check_guest(system):
    if os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted':
        raise AdmissionError('hosted runner cannot activate Windows lab rules')
    ps = system / 'WindowsPowerShell/v1.0/powershell.exe'
    script = ("$ErrorActionPreference='Stop'; $c=Get-CimInstance Win32_ComputerSystem; "
              "if ($c.Manufacturer -cne 'Microsoft Corporation' -or $c.Model -cne 'Virtual Machine') { exit 3 }; "
              "if (@(Get-NetRoute -PolicyStore ActiveStore | Where-Object DestinationPrefix -In '0.0.0.0/0','::/0').Count) { exit 4 }; "
              "Write-Output 'ISOLATED_HYPERV_GUEST_NO_DEFAULT_ROUTE'")
    check = subprocess.run([str(ps), '-NoProfile', '-NonInteractive', '-Command', script],
                           text=True, capture_output=True, timeout=15, cwd=system)
    if (check.returncode or check.stderr or
            check.stdout.strip() != 'ISOLATED_HYPERV_GUEST_NO_DEFAULT_ROUTE'):
        raise AdmissionError('explicit isolated Hyper-V guest with no default route required')


class Worker:
    def __init__(self, *, root, scratch, system, payload, filters, lease, conditions):
        self.filters, self.lease, self.conditions = filters, lease, conditions
        self.observer = root / OBSERVER
        self.system = system
        self.output = scratch / 'trial.log'
        self.errors = scratch / 'error.log'
        self._closed = False
        self._verified = False
        self._commit_confirmed = False
        self.process = None
        check_guest(system)
        plan = scratch / 'approved-input'
        with plan.open('xb') as data:
            data.write(payload.encode('ascii'))
        # No shell. Only pinned executable names, protected staging and system PATH.
        self.env = {'SystemRoot': str(system.parent), 'PATH': str(system)}
        with plan.open('rb') as data, self.output.open('xb') as out, self.errors.open('xb') as err:
            self.process = subprocess.Popen([str(root / HELPER), '--isolated-lab',
                                             '--country-app-probe', str(root / COUNTRY_PEER_EXE), '--exact-prefixes'],
                                            stdin=data, stdout=out, stderr=err, cwd=system, env=self.env)

    def committed(self):
        if self.finished():
            return False
        if not self._commit_confirmed:
            # The owned process appends to the protected transcript. Parse the
            # immutable commit record once, but continue checking child liveness.
            self._commit_confirmed = confirmed_commit(
                bounded_read(self.output), self.filters, self.lease, self.conditions)
        return self._commit_confirmed and not self.finished()

    def finished(self):
        return self.process.poll() is not None

    def finish(self):
        if self._closed:
            if not self._verified:
                raise AdmissionError('prior cleanup not confirmed')
            return
        self._closed = True
        if not self.finished():
            self.process.kill()
        self.process.wait(timeout=8)
        keys = extract_keys(bounded_read(self.output), self.filters)
        result = subprocess.run([str(self.observer), '--isolated-lab'], input=keys.payload(),
                                encoding='ascii', errors='strict', capture_output=True,
                                timeout=12, cwd=self.system, env=self.env)
        if classify(keys, result.returncode, result.stdout, result.stderr) != 'KNOWN_KEYS_ABSENT':
            raise AdmissionError('independent known-key cleanup not confirmed')
        self._verified = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--isolated-hyperv-lab', action='store_true', required=True)
    parser.add_argument('--client-sid', required=True)
    parser.add_argument('--approve-digest', required=True)
    for name in ('helper', 'observer', 'peer'):
        parser.add_argument('--'+name+'-sha256', required=True)
    args = parser.parse_args()
    sid = winpipe.account_sid(args.client_sid)
    api = custody._FileApi()
    if sys.platform != 'win32' or api.process_sid() != winpipe.SYSTEM_SID:
        raise AdmissionError('trusted Windows SYSTEM lab console required')
    parent = api.program_files()
    root = parent / ROOT_NAME
    # Ask Windows for the actual System32 path, never trust a shell environment.
    import ctypes as c
    buf = c.create_unicode_buffer(260)
    k = c.WinDLL('kernel32', use_last_error=True)
    length = k.GetSystemDirectoryW(buf, len(buf))
    if not 0 < length < len(buf):
        raise AdmissionError('system directory unavailable')
    system = Path(buf.value)
    check_guest(system)
    with ExitStack() as stack:
        stack.enter_context(api.open_object(parent, directory=True))
        directory, _ = stack.enter_context(api.open_object(root, directory=True))
        api.check_custody(directory, directory=True)
        for name, hexdigest in ((HELPER, args.helper_sha256), (OBSERVER, args.observer_sha256),
                                (COUNTRY_PEER_EXE, args.peer_sha256)):
            if not re.fullmatch('[a-f0-9]{64}', hexdigest):
                raise AdmissionError('independently approved executable SHA-256 required')
            handle, info = stack.enter_context(api.open_object(root / name, directory=False))
            api.check_custody(handle, directory=False)
            if sha256(api.read_plan(handle, info)).hexdigest() != hexdigest:
                raise AdmissionError('protected lab binary hash refused')
        handle, info = stack.enter_context(api.open_object(root / custody.PLAN_NAME, directory=False))
        api.check_custody(handle, directory=False)
        plan = custody.decode_plan(api.read_plan(handle, info))
        filters, payload = country_app_payload(plan, args.approve_digest, exact=True)
        # Keep records in protected scratch for independent recovery after interruption.
        scratch = Path(tempfile.mkdtemp(prefix='country-trial-', dir=root))
        with winpipe.listen(sid, country_lab=True, accept_timeout=30, session_timeout=8) as stream:
            serve_session(stream, plan, lambda: Worker(root=root, scratch=scratch, system=system,
                                                        payload=payload, filters=filters, lease=plan.lease_seconds,
                                                        conditions=plan.prefix_count * len(plan.directions)))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f'COUNTRY_LAB_STOP: {exc}', file=sys.stderr)
        raise SystemExit(2)
