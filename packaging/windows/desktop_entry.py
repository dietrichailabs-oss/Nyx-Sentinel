"""Frozen Windows monitor-only desktop entry. No command/IPC activation path."""
import sys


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


def main():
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
