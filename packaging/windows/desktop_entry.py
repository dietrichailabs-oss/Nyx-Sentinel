"""Frozen Windows monitor-only desktop entry. Explicit status-only IPC; no activation."""
import sys
import os


def elevated():
    """Fail closed if the current token cannot be queried. No elevation."""
    import ctypes as c
    from ctypes import wintypes as w
    kernel = c.WinDLL('kernel32', use_last_error=True)
    advapi = c.WinDLL('advapi32', use_last_error=True)
    kernel.GetCurrentProcess.argtypes = []
    kernel.GetCurrentProcess.restype = w.HANDLE
    kernel.CloseHandle.argtypes = [w.HANDLE]
    kernel.CloseHandle.restype = w.BOOL
    advapi.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, c.POINTER(w.HANDLE)]
    advapi.OpenProcessToken.restype = w.BOOL
    advapi.GetTokenInformation.argtypes = [w.HANDLE, c.c_int, c.c_void_p, w.DWORD, c.POINTER(w.DWORD)]
    advapi.GetTokenInformation.restype = w.BOOL
    token = w.HANDLE()
    if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x0008, c.byref(token)):
        raise c.WinError(c.get_last_error())
    try:
        flag, size = w.DWORD(), w.DWORD()
        if not advapi.GetTokenInformation(token, 20, c.byref(flag), c.sizeof(flag), c.byref(size)):
            raise c.WinError(c.get_last_error())
        if size.value != c.sizeof(flag) or flag.value not in (0, 1):
            raise RuntimeError('Unexpected token elevation response')
        return bool(flag.value)
    finally:
        kernel.CloseHandle(token)


def error(text):
    if sys.platform == 'win32':
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, text, 'Nyx Sentinel Preview', 0x10)
    elif sys.stderr is not None:
        print(text, file=sys.stderr)


def verify_dashboard_widgets(root, dashboard):
    """Check actual live overview widgets, not the unused legacy shell field."""
    main = dashboard.main
    graph = dashboard.graph
    if (not root.winfo_children() or main is None or not main.winfo_exists()
            or not main.winfo_children() or graph is None or not graph.winfo_exists()):
        raise RuntimeError('desktop widget construction failed')


def verify_untrusted_status_pipe():
    """Disposable hosted negative fixture: real local pipe, never SYSTEM or WFP."""
    import ctypes as c
    from nyx_sentinel import winpipe, windows_status
    if (os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted'
            or os.environ.get('GITHUB_REPOSITORY') != 'dietrichailabs-oss/Nyx-Sentinel'
            or os.environ.get('GITHUB_REF') not in ('refs/heads/engineering/m0.17-native-ci',
                                                    'refs/heads/engineering/release-acceptance')
            or os.environ.get('GITHUB_EVENT_NAME') != 'push' or elevated()):
        raise RuntimeError('hosted restricted fixture required')
    api = winpipe._Api()
    sid = winpipe.account_sid(api.process_sid())
    # Deliberately wrong owner and overly broad client ACE. Never weaken or
    # substitute the actual production client ACL check. FIRST_INSTANCE refuses
    # a collision; this fixture cannot replace an existing service endpoint.
    sddl = f'O:{sid}D:P(A;;0x1f01ff;;;SY)(A;;0x1f01ff;;;{sid})'
    sd = c.c_void_p()
    api.check(api.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, c.byref(sd), None))
    try:
        sa = winpipe._SecurityAttributes(c.sizeof(winpipe._SecurityAttributes), sd, False)
        handle = api.checked_handle(api.CreateNamedPipeW(winpipe.PIPE_NAME, 0x80003, 0x9, 1,
                                                       8192, 8192, 0, c.byref(sa)))
    finally:
        api.LocalFree(sd)
    try:
        try:
            windows_status.inspect_status(windows_status.WindowsStatusEndpoint(sid, 'a'*64))
        except winpipe.AdmissionError as exc:
            if str(exc) != 'unexpected pipe owner or access policy':
                raise RuntimeError('wrong native refusal category') from None
        else:
            raise RuntimeError('untrusted native pipe admitted')
    finally:
        api.check(api.CloseHandle(handle))


def verify_pipe_open_attribute_requirement(sid):
    """Hosted-only native A/B: same request, one read-attribute ACL bit differs."""
    import ctypes as c
    from ctypes import wintypes as w
    from nyx_sentinel import winpipe
    if (os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted'
            or os.environ.get('GITHUB_REPOSITORY') != 'dietrichailabs-oss/Nyx-Sentinel'
            or os.environ.get('GITHUB_REF') not in ('refs/heads/engineering/m0.17-native-ci',
                                                    'refs/heads/engineering/release-acceptance')
            or os.environ.get('GITHUB_EVENT_NAME') != 'push' or elevated()):
        raise RuntimeError('hosted restricted fixture required')
    api = winpipe._Api()
    if api.process_sid() != sid or winpipe.account_sid(sid) != sid:
        raise RuntimeError('fixture account mismatch')
    old_access = winpipe.CLIENT_ACCESS & ~0x80
    if winpipe.CLIENT_ACCESS ^ old_access != 0x80:
        raise RuntimeError('unexpected attribute comparison')
    advapi = c.WinDLL('advapi32', use_last_error=True)
    get_dacl = advapi.GetSecurityDescriptorDacl
    get_dacl.argtypes = [c.c_void_p, c.POINTER(w.BOOL), c.POINTER(c.c_void_p), c.POINTER(w.BOOL)]
    get_dacl.restype = w.BOOL
    set_security = advapi.SetSecurityInfo
    set_security.argtypes = [w.HANDLE, w.DWORD, w.DWORD, c.c_void_p, c.c_void_p, c.c_void_p, c.c_void_p]
    set_security.restype = w.DWORD
    for mask, should_open in ((old_access, False), (winpipe.CLIENT_ACCESS, True)):
        # Self-owned test endpoint, never a trusted SYSTEM service. Fixed local
        # first instance, no data transfer, no change to any ambient endpoint.
        initial = f'O:{sid}D:P(A;;0x1f01ff;;;SY)(A;;0x1f01ff;;;{sid})'
        sd = c.c_void_p()
        api.check(api.ConvertStringSecurityDescriptorToSecurityDescriptorW(initial, 1, c.byref(sd), None))
        try:
            sa = winpipe._SecurityAttributes(c.sizeof(winpipe._SecurityAttributes), sd, False)
            # WRITE_DAC belongs only to the disposable test creator handle,
            # never the client mask or production pipe open mode.
            server = api.checked_handle(api.CreateNamedPipeW(winpipe.PIPE_NAME, 0xC0003, 0x9, 1,
                                                            8192, 8192, 0, c.byref(sa)))
        finally:
            api.LocalFree(sd)
        try:
            # Narrow the ACL on our exact newly created test handle. The
            # already-open server handle retains its original access.
            sd = c.c_void_p()
            target = f'D:P(A;;0x1f01ff;;;SY)(A;;0x{mask:x};;;{sid})'
            api.check(api.ConvertStringSecurityDescriptorToSecurityDescriptorW(target, 1, c.byref(sd), None))
            try:
                present, defaulted, acl = w.BOOL(), w.BOOL(), c.c_void_p()
                api.check(get_dacl(sd, c.byref(present), c.byref(acl), c.byref(defaulted)))
                if not present.value or not acl.value:
                    raise RuntimeError('missing fixture ACL')
                error = set_security(server, 6, 0x80000004, None, None, acl, None)
                if error:
                    raise c.WinError(error)
            finally:
                api.LocalFree(sd)
            owner, actual_acl, actual_sd = c.c_void_p(), c.c_void_p(), c.c_void_p()
            error = api.GetSecurityInfo(server, 6, 5, c.byref(owner), None,
                                        c.byref(actual_acl), None, c.byref(actual_sd))
            if error:
                raise c.WinError(error)
            try:
                control, rev = w.WORD(), w.DWORD()
                api.check(api.GetSecurityDescriptorControl(actual_sd, c.byref(control), c.byref(rev)))
                size = winpipe._AclSize()
                api.check(api.GetAclInformation(actual_acl, c.byref(size), c.sizeof(size), 2))
                if (api.sid_text(owner) != sid or (control.value & 0x1004) != 0x1004
                        or size.count != 2):
                    raise RuntimeError('fixture ACL readback refused')
                actual = []
                for i in range(size.count):
                    ptr = c.c_void_p()
                    api.check(api.GetAce(actual_acl, i, c.byref(ptr)))
                    header = c.string_at(ptr, 8)
                    if header[:2] != b'\x00\x00' or int.from_bytes(header[2:4], 'little') < 16:
                        raise RuntimeError('fixture ACE readback refused')
                    actual.append((int.from_bytes(header[4:8], 'little'), api.sid_text(ptr.value + 8)))
                if actual != [(winpipe.SYSTEM_ACCESS, winpipe.SYSTEM_SID), (mask, sid)]:
                    raise RuntimeError('fixture access readback refused')
            finally:
                api.LocalFree(actual_sd)
            # Hold the CreateFile request constant across both cases. This
            # measures the Win32 implicit attribute access, not an ACL fallback.
            client = api.CreateFileW(winpipe.PIPE_NAME, old_access, 0, None, 3, 0x110000, None)
            if client in (None, 0, winpipe.INVALID_HANDLE):
                code = c.get_last_error()
                if should_open or code != 5:
                    raise RuntimeError('attribute comparison unexpected refusal')
            else:
                api.check(api.CloseHandle(client))
                if not should_open:
                    raise RuntimeError('attribute comparison unexpected admission')
        finally:
            api.check(api.CloseHandle(server))


def verify_authenticated_status(dashboard, sid, stage):
    """Hosted-only positive fixture; the real GUI sends one authenticated status."""
    import ctypes as c
    from ctypes import wintypes as w
    from ipaddress import ip_network
    import time
    from nyx_sentinel import enforcement, ranges, winpipe, windows_status
    if (os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted'
            or os.environ.get('GITHUB_REPOSITORY') != 'dietrichailabs-oss/Nyx-Sentinel'
            or os.environ.get('GITHUB_REF') != 'refs/heads/engineering/m0.17-native-ci'
            or os.environ.get('GITHUB_EVENT_NAME') != 'push' or elevated()):
        raise RuntimeError('hosted restricted fixture required')
    stage('status_auth_plan')
    network = ip_network('8.8.8.0/24')
    plan = enforcement.build_plan(
        [ranges.RangeRecord(int(network.network_address), int(network.broadcast_address), 4)],
        essential=('1.1.1.1/32',), lease_seconds=5)
    # WaitNamedPipe does not connect or consume the single server session.
    kernel = c.WinDLL('kernel32', use_last_error=True)
    wait = kernel.WaitNamedPipeW
    wait.argtypes = [w.LPCWSTR, w.DWORD]
    wait.restype = w.BOOL
    stage('status_auth_wait')
    deadline = time.monotonic() + 8
    while not wait(winpipe.PIPE_NAME, 200):
        code = c.get_last_error()
        if code == 5:
            raise PermissionError('status fixture wait refused')
        if code not in (2, 121, 231):
            raise OSError('status fixture wait failed')
        if time.monotonic() >= deadline:
            raise TimeoutError('status fixture not available')
        time.sleep(0.05)
    stage('status_auth_button')
    from nyx_sentinel import gui
    dashboard._navigate('overview')
    dashboard._navigate('about')
    # Replace only the modal text prompt in this hosted-only smoke; actual
    # token lookup and the authenticated transport remain native.
    original_prompt = gui.simpledialog.askstring
    try:
        for response in (None, 'invalid', plan.digest):
            gui.simpledialog.askstring = lambda *args, **kwargs: response
            dashboard._configure_windows_status()
            if response != plan.digest and (dashboard.review_endpoint is not None
                    or dashboard.review_button.cget('state') != 'disabled'):
                raise RuntimeError('invalid or cancelled status configuration admitted')
    finally:
        gui.simpledialog.askstring = original_prompt
    if dashboard.review_endpoint != windows_status.WindowsStatusEndpoint(sid, plan.digest) or dashboard.review_busy:
        raise RuntimeError('explicit status configuration did not bind local token')
    if dashboard.review_button.cget('state') != 'normal':
        raise RuntimeError('explicit status option unavailable')
    dashboard.review_button.invoke()
    stage('status_auth_response')
    receipt = dashboard.review_queue.get(timeout=3)
    expected = (f'Authenticated inactive snapshot: {plan.prefix_count:,} prefixes, '
                f'{plan.lease_seconds}s reviewed lease. SHA-256 matched. Disconnected. '
                'No approval or firewall action performed.')
    if receipt != expected:
        # Only exact fixed GUI refusal messages are classified; never emit the
        # received text, response data, SIDs or paths.
        for kind in (winpipe.AdmissionError, winpipe.PipeOpenPermissionError,
                     winpipe.PipeAclPermissionError, winpipe.PipeModePermissionError,
                     winpipe.PipeReadPermissionError, winpipe.PipeWritePermissionError,
                     PermissionError, TimeoutError, FileNotFoundError, OSError, ValueError):
            if receipt == f'Service inspection refused or unavailable: {kind.__name__}. No approval sent.':
                raise kind('authenticated status exchange refused')
        raise RuntimeError('unexpected status receipt')


def offline_smoke(*, native_status=False):
    """Hosted frozen import/widget smoke; only explicit negative local IPC, no network."""
    import json
    from pathlib import Path
    if os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted':
        return 2
    phase = 'token_and_frozen'
    def stage(value):
        nonlocal phase
        phase = value
    scratch = None
    report = None
    try:
        if elevated() or not getattr(sys, 'frozen', False):
            return 2
        scratch = Path(os.environ['LOCALAPPDATA']).resolve(strict=True)
        report = Path(os.environ['NYX_SENTINEL_SMOKE_REPORT']).resolve()
        if report.parent != scratch or report.name != 'desktop-smoke.json' or any(scratch.iterdir()):
            return 2
        phase = 'imports'
        import tkinter as tk
        import psutil
        from nyx_sentinel import country, enforcement, gui, monitor, window_chrome, windows_status, review_wire, winpipe
        base = Path(sys._MEIPASS).resolve(strict=True)
        for mod in (country, enforcement, gui, monitor, window_chrome, windows_status, review_wire, winpipe, psutil):
            if not Path(mod.__file__).resolve().is_relative_to(base):
                raise RuntimeError('import escaped frozen bundle')
        phase = 'tk_root'
        root = tk.Tk()
        try:
            root.withdraw()
            phase = 'dashboard'
            dashboard = gui.Dashboard(root)
            if dashboard.review_endpoint is not None or dashboard.history_store is not None:
                raise RuntimeError('unexpected service or history activation')
            dashboard.active = False
            root.update_idletasks()  # never dispatch scheduled monitor polls
            verify_dashboard_widgets(root, dashboard)
            dashboard._navigate('about')
            if dashboard.review_button.cget('state') != 'disabled':
                raise RuntimeError('default status must be disabled')
            phase = 'status_transport'
            # Real native token identity refusal, before opening any named pipe.
            actual_sid = winpipe._Api().process_sid()
            if native_status:
                phase = 'status_authenticated_exchange'
                verify_authenticated_status(dashboard, actual_sid, stage)
            else:
                wrong_sid = 'S-1-5-21-1-2-3-4' if actual_sid != 'S-1-5-21-1-2-3-4' else 'S-1-5-21-1-2-3-5'
                dashboard.review_endpoint = windows_status.WindowsStatusEndpoint(wrong_sid, 'a'*64)
                dashboard._navigate('overview')
                dashboard._navigate('about')
                if dashboard.review_button.cget('state') != 'normal':
                    raise RuntimeError('explicit status option unavailable')
                dashboard._inspect_review_service()
                receipt = dashboard.review_queue.get(timeout=3)
                if receipt != 'Service inspection refused or unavailable: AdmissionError. No approval sent.':
                    raise RuntimeError('unexpected wrong-account result')
                phase = 'status_spoof_pipe'
                verify_untrusted_status_pipe()
                phase = 'status_attribute_requirement'
                verify_pipe_open_attribute_requirement(actual_sid)
            phase = 'dashboard_exit'
            dashboard.exit()
        except BaseException:
            try:
                root.destroy()
            except tk.TclError:
                pass
            raise
        phase = 'country_planner'
        store = country.CountryStore(scratch / 'synthetic')
        store.put('US', b'{"countryCode":"US","prefixes":{"ipv4":["8.8.8.0/24"],"ipv6":[]}}')
        store.set_staged(['US'])
        plan = store.compile_staged(essential=('8.8.8.8/32',), directions=('out',), lease_seconds=30).plan
        if enforcement.validate_plan(plan) != plan:
            raise RuntimeError('planner validation failed')
        phase = 'report'
        with report.open('x', encoding='utf-8') as stream:
            json.dump({'status':'PASS','token_elevated':False,'frozen':True,
                       'widgets':'constructed and destroyed','planner':'PASS',
                       'monitor_poll':'NOT RUN','firewall':'NOT RUN','release':'BLOCKED',
                       'status_default':'DISABLED',
                       'status_wrong_account':'NOT RUN' if native_status else 'REFUSED',
                       'status_untrusted_pipe':'NOT RUN' if native_status else 'REFUSED',
                       'status_attribute_requirement':'NOT RUN' if native_status else 'PASS',
                       'status_authenticated_exchange':'PASS' if native_status else 'NOT RUN'}, stream)
        return 0
    except Exception as exc:
        # Only a fixed stage and exception class, never messages, paths or private data.
        if report is not None and scratch is not None and report.parent == scratch and report.name == 'desktop-smoke.json':
            try:
                with report.open('x', encoding='utf-8') as stream:
                    json.dump({'status':'FAIL', 'phase':phase,
                               'exception_type':type(exc).__name__, 'firewall':'NOT RUN'}, stream)
            except (OSError, ValueError):
                pass
        return 2


def main():
    if sys.platform == 'win32' and sys.argv[1:] == ['--offline-smoke']:
        return offline_smoke()
    if sys.platform == 'win32' and sys.argv[1:] == ['--native-status-smoke']:
        return offline_smoke(native_status=True)
    args = sys.argv[1:]
    if sys.platform != 'win32' or (args and not (len(args) == 3 and args[0] == '--review-status')):
        error('Windows preview: launch without arguments or explicitly supply --review-status SID SHA256.')
        return 2
    try:
        if elevated():
            error('Run Nyx Sentinel as a regular user, not as administrator.')
            return 2
    except (OSError, RuntimeError, AttributeError):
        error('Cannot verify a non-elevated token. Startup refused.')
        return 2
    try:
        from nyx_sentinel.gui import launch
        if args:
            from nyx_sentinel.windows_status import WindowsStatusEndpoint
            launch(review_endpoint=WindowsStatusEndpoint(args[1], args[2]))
        else:
            launch()
    except Exception:
        # Do not expose local connection data or user paths in the error dialog.
        error('Desktop startup failed. See the engineering acceptance instructions.')
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
