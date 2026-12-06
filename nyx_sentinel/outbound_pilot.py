"""Desktop bridge for a separately elevated, package-pinned outbound pilot."""
from contextlib import ExitStack, contextmanager
from hashlib import file_digest
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
import re
import sys
from time import monotonic
from uuid import uuid4

from .pilot_build import HELPER_SHA256, DEFAULT_MAIN, DEFAULT_PEER

HELPER = "nyx-sentinel-auto-outbound.exe"
PRIVATE = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def endpoints(local, peer):
    addresses = tuple(IPv4Address(value.strip()) for value in (local, peer))
    if addresses[0] == addresses[1] or any(
        not any(addr in net for net in PRIVATE) or int(addr) & 255 in (0, 255)
        for addr in addresses
    ):
        raise ValueError("Enter two different private IPv4 host addresses.")
    return tuple(map(str, addresses))


def range_scope(local, peer):
    local, peer = endpoints(local, peer)
    network = IPv4Network(f"{peer}/30", strict=False)
    if IPv4Address(local) in network or IPv4Address(peer) in (network.network_address, network.broadcast_address):
        raise ValueError("Use a Little Bro host inside a /30 that does not include Main.")
    return local, peer, network


def enabled():
    return (
        sys.platform == "win32"
        and bool(getattr(sys, "frozen", False))
        and re.fullmatch(r"[a-f0-9]{64}", HELPER_SHA256) is not None
    )


class PilotCanceled(Exception):
    """Windows did not grant elevation."""


class PilotUnconfirmed(Exception):
    """A process was launched but no final status could be verified."""


@contextmanager
def _locked_image(path, expected):
    import ctypes as c
    from ctypes import wintypes as w
    import msvcrt
    import os

    k = c.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
    k.CreateFileW.restype = w.HANDLE
    k.CloseHandle.argtypes = [w.HANDLE]
    k.CloseHandle.restype = w.BOOL
    k.GetDriveTypeW.argtypes = [w.LPCWSTR]
    k.GetDriveTypeW.restype = w.UINT
    k.GetFileInformationByHandleEx.argtypes = [w.HANDLE, c.c_int, w.LPVOID, w.DWORD]
    k.GetFileInformationByHandleEx.restype = w.BOOL
    k.GetFileType.argtypes = [w.HANDLE]
    k.GetFileType.restype = w.DWORD

    class Tag(c.Structure):
        _fields_ = [("attributes", w.DWORD), ("reparse_tag", w.DWORD)]

    if not re.fullmatch(r"[a-zA-Z]:\\", path.anchor) or k.GetDriveTypeW(path.anchor) != 3:
        raise ValueError("The pilot must be extracted to a local fixed drive.")

    def open_object(p, directory):
        access = 0x80 if directory else 0x80000000  # FILE_READ_ATTRIBUTES / GENERIC_READ
        share = 3 if directory else 1  # no delete/rename, no write on image
        flags = 0x00200000 | (0x02000000 if directory else 0)  # reparse point / backup semantics
        handle = k.CreateFileW(str(p), access, share, None, 3, flags, None)
        if handle in (None, c.c_void_p(-1).value):
            raise c.WinError(c.get_last_error())
        info = Tag()
        if (not k.GetFileInformationByHandleEx(handle, 9, c.byref(info), c.sizeof(info))
                or info.attributes & 0x400 or bool(info.attributes & 0x10) != directory
                or k.GetFileType(handle) != 1):
            k.CloseHandle(handle)
            raise ValueError("Pilot path must contain only ordinary local files and directories.")
        return handle

    with ExitStack() as guard:
        for parent in reversed(path.parents):
            handle = open_object(parent, True)
            guard.callback(k.CloseHandle, handle)
        handle = open_object(path, False)
        try:
            fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        except OSError:
            k.CloseHandle(handle)
            raise
        with os.fdopen(fd, "rb") as stream:
            if file_digest(stream, "sha256").hexdigest() != expected:
                raise ValueError("Pilot helper checksum does not match this desktop build.")
            yield


def _run_elevated(path, args, poll=None):
    import ctypes as c
    from ctypes import wintypes as w

    class Execute(c.Structure):
        _fields_ = [
            ("cbSize", w.DWORD), ("fMask", w.ULONG), ("hwnd", w.HWND),
            ("lpVerb", w.LPCWSTR), ("lpFile", w.LPCWSTR), ("lpParameters", w.LPCWSTR),
            ("lpDirectory", w.LPCWSTR), ("nShow", c.c_int), ("hInstApp", w.HINSTANCE),
            ("lpIDList", w.LPVOID), ("lpClass", w.LPCWSTR), ("hkeyClass", w.HKEY),
            ("dwHotKey", w.DWORD), ("hIcon", w.HANDLE), ("hProcess", w.HANDLE),
        ]

    k = c.WinDLL("kernel32", use_last_error=True)
    shell = c.WinDLL("shell32", use_last_error=True)
    ole = c.WinDLL("ole32", use_last_error=True)
    ole.CoInitializeEx.argtypes = [w.LPVOID, w.DWORD]
    ole.CoInitializeEx.restype = c.c_long
    shell.ShellExecuteExW.argtypes = [c.POINTER(Execute)]
    shell.ShellExecuteExW.restype = w.BOOL
    k.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]
    k.WaitForSingleObject.restype = w.DWORD
    k.GetExitCodeProcess.argtypes = [w.HANDLE, c.POINTER(w.DWORD)]
    k.GetExitCodeProcess.restype = w.BOOL
    k.CloseHandle.argtypes = [w.HANDLE]
    k.CloseHandle.restype = w.BOOL
    k.GetSystemDirectoryW.argtypes = [w.LPWSTR, w.UINT]
    k.GetSystemDirectoryW.restype = w.UINT
    directory = c.create_unicode_buffer(32768)
    size = k.GetSystemDirectoryW(directory, len(directory))
    if not 0 < size < len(directory):
        raise OSError("Could not determine the Windows system directory.")
    if ole.CoInitializeEx(None, 2 | 4) < 0:  # apartment threaded, no OLE1 DDE
        raise OSError("Could not initialize the Windows elevation dialog.")
    try:
        launch = Execute()
        launch.cbSize = c.sizeof(Execute)
        launch.fMask = 0x40 | 0x100  # process handle, synchronous shell invocation
        launch.lpVerb = "runas"
        launch.lpFile = str(path)
        launch.lpParameters = args
        launch.lpDirectory = directory.value
        launch.nShow = 1
        if not shell.ShellExecuteExW(c.byref(launch)):
            error = c.get_last_error()
            if error == 1223:
                raise PilotCanceled
            raise c.WinError(error)
        if not launch.hProcess:
            raise PilotUnconfirmed
        try:
            code = w.DWORD()
            deadline = monotonic() + 45
            while True:
                result = k.WaitForSingleObject(launch.hProcess, 100 if poll else 45000)
                if result == 0:
                    break
                if result != 258 or monotonic() >= deadline:
                    raise PilotUnconfirmed
                if poll:
                    try:
                        poll()
                    except OSError as exc:
                        raise PilotUnconfirmed from exc
            if not k.GetExitCodeProcess(launch.hProcess, c.byref(code)):
                raise PilotUnconfirmed
            return code.value
        finally:
            k.CloseHandle(launch.hProcess)
    finally:
        ole.CoUninitialize()


def run(local, peer):
    local, peer = endpoints(local, peer)
    if not enabled():
        raise ValueError("The outbound pilot is not bundled in this build.")
    path = Path(sys.executable).parent / HELPER
    with _locked_image(path, HELPER_SHA256):
        return _run_elevated(path, f"--main {local} {peer}")


@contextmanager
def _range_signals():
    import ctypes as c
    from ctypes import wintypes as w

    class Security(c.Structure):
        _fields_ = [("length", w.DWORD), ("descriptor", w.LPVOID), ("inherit", w.BOOL)]

    k = c.WinDLL("kernel32", use_last_error=True)
    a = c.WinDLL("advapi32", use_last_error=True)
    convert = a.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = [w.LPCWSTR, w.DWORD, c.POINTER(w.LPVOID), w.LPVOID]
    convert.restype = w.BOOL
    k.CreateEventW.argtypes = [c.POINTER(Security), w.BOOL, w.BOOL, w.LPCWSTR]
    k.CreateEventW.restype = w.HANDLE
    k.CloseHandle.argtypes = [w.HANDLE]
    k.CloseHandle.restype = w.BOOL
    k.LocalFree.argtypes = [w.HLOCAL]
    k.LocalFree.restype = w.HLOCAL
    k.SetEvent.argtypes = [w.HANDLE]
    k.SetEvent.restype = w.BOOL
    k.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]
    k.WaitForSingleObject.restype = w.DWORD

    descriptor = w.LPVOID()
    # Keep both events private to the creator, local administrators and SYSTEM.
    if not convert("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)", 1, c.byref(descriptor), None):
        raise c.WinError(c.get_last_error())
    security = Security(c.sizeof(Security), descriptor, False)
    nonce = uuid4().hex
    with ExitStack() as guard:
        guard.callback(k.LocalFree, descriptor)

        def create(suffix):
            c.set_last_error(0)
            handle = k.CreateEventW(c.byref(security), True, False, rf"Local\NyxSentinelRange-{nonce}-{suffix}")
            last_error = c.get_last_error()
            if not handle:
                raise c.WinError(last_error)
            guard.callback(k.CloseHandle, handle)
            if last_error == 183:
                raise OSError("A range session event already exists.")
            return handle

        off, active = create("off"), create("active")

        def stop():
            if not k.SetEvent(off):
                raise c.WinError(c.get_last_error())

        def is_active():
            state = k.WaitForSingleObject(active, 0)
            if state not in (0, 258):
                raise c.WinError(c.get_last_error())
            return state == 0

        yield nonce, stop, is_active


def run_range(local, peer, off, on_state):
    local, peer, _ = range_scope(local, peer)
    if not enabled():
        raise ValueError("The range pilot is not bundled in this build.")
    path = Path(sys.executable).parent / HELPER
    with _locked_image(path, HELPER_SHA256), _range_signals() as (nonce, stop, is_active):
        previous = False

        def poll():
            nonlocal previous
            if off.is_set():
                stop()
            active = is_active()
            if active != previous:
                on_state(active)
                previous = active

        if off.is_set():
            return 5
        return _run_elevated(path, f"--range {local} {peer} {nonce}", poll)
