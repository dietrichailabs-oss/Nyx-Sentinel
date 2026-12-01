"""Frozen Windows monitor-only desktop entry. No command/IPC activation path."""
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


def offline_smoke():
    """Hosted frozen import/widget smoke; no live observation, IPC, or network."""
    import json
    from pathlib import Path
    if os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted':
        return 2
    phase = 'token_and_frozen'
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
        from nyx_sentinel import country, enforcement, gui, monitor, window_chrome
        base = Path(sys._MEIPASS).resolve(strict=True)
        for mod in (country, enforcement, gui, monitor, window_chrome, psutil):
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
                       'monitor_poll':'NOT RUN','firewall':'NOT RUN','release':'BLOCKED'}, stream)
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
    if sys.platform != 'win32' or sys.argv[1:]:
        error('Windows desktop preview only; launch without arguments.')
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
        launch()
    except Exception:
        # Do not expose local connection data or user paths in the error dialog.
        error('Desktop startup failed. See the engineering acceptance instructions.')
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
