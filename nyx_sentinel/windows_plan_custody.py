"""Read-only Windows approved-plan custody for an administrator-provisioned service.

The caller supplies an independent approved semantic digest. Only a fixed file
in a direct child of the local Program Files directory is admitted. No WFP,
installation, recovery restart, or policy approval is performed here.
"""
from __future__ import annotations
import ctypes as C
from ctypes import wintypes as W
from contextlib import contextmanager
from pathlib import Path
import re
import secrets
from . import winpipe
from .lab_control import decode_plan, MAX_PLAN_BYTES
from .review_wire import AdmissionError

ADMIN = 'S-1-5-32-544'
PLAN_NAME = 'approved-plan.json'
FULL = 0x1f01ff


def verify_custody(owner, protected, aces, *, directory):
    flags = 3 if directory else 0
    expected = {(0, flags, FULL, ADMIN), (0, flags, FULL, winpipe.SYSTEM_SID)}
    if (owner not in (ADMIN, winpipe.SYSTEM_SID) or protected is not True
            or len(aces) != 2 or set(aces) != expected):
        raise AdmissionError('approved plan custody refused')


def verify_object(attributes, links, *, directory):
    if (attributes & 0x400 or bool(attributes & 0x10) != directory
            or not directory and links != 1):
        raise AdmissionError('approved plan object refused')


class _Info(C.Structure):
    _fields_ = [('attributes', W.DWORD), ('creation', W.FILETIME),
                ('access', W.FILETIME), ('write', W.FILETIME),
                ('volume', W.DWORD), ('size_high', W.DWORD), ('size_low', W.DWORD),
                ('links', W.DWORD), ('index_high', W.DWORD), ('index_low', W.DWORD)]


class _FileApi(winpipe._Api):
    def __init__(self):
        super().__init__()
        k = C.WinDLL('kernel32', use_last_error=True)
        s = C.WinDLL('shell32', use_last_error=True)
        self.info = k.GetFileInformationByHandle
        self.info.argtypes = [W.HANDLE, C.POINTER(_Info)]
        self.info.restype = W.BOOL
        self.drive_type = k.GetDriveTypeW
        self.drive_type.argtypes = [W.LPCWSTR]
        self.drive_type.restype = W.UINT
        self.folder = s.SHGetFolderPathW
        self.folder.argtypes = [W.HWND, C.c_int, W.HANDLE, W.DWORD, W.LPWSTR]
        self.folder.restype = C.c_long

    def program_files(self):
        buf = C.create_unicode_buffer(260)
        if self.folder(None, 0x26, None, 0, buf) != 0:
            raise AdmissionError('known folder unavailable')
        path = Path(buf.value)
        if not path.is_absolute() or self.drive_type(path.anchor) != 3:
            raise AdmissionError('local fixed volume required')
        return path

    @contextmanager
    def open_object(self, path, *, directory):
        # Deny competing write/delete opens. Open the object, not its reparse
        # target. All metadata and bytes are obtained from this same handle.
        flags = 0x00200000 | (0x02000000 if directory else 0)
        handle = self.checked_handle(self.CreateFileW(str(path),
            0x20080 if directory else 0x20081, 1, None, 3, flags, None))
        try:
            info = _Info()
            self.check(self.info(handle, C.byref(info)))
            verify_object(info.attributes, info.links, directory=directory)
            yield handle, info
        finally:
            if not self.CloseHandle(handle):
                raise AdmissionError('approved plan handle cleanup unconfirmed')

    def check_custody(self, handle, *, directory):
        owner, dacl, sd = C.c_void_p(), C.c_void_p(), C.c_void_p()
        error = self.GetSecurityInfo(handle, 1, 5, C.byref(owner), None,
                                     C.byref(dacl), None, C.byref(sd))
        if error:
            raise AdmissionError('approved plan security unavailable')
        try:
            if not owner.value or not dacl.value or not sd.value:
                raise AdmissionError('missing approved plan security')
            control, rev = W.WORD(), W.DWORD()
            self.check(self.GetSecurityDescriptorControl(sd, C.byref(control), C.byref(rev)))
            size = winpipe._AclSize()
            self.check(self.GetAclInformation(dacl, C.byref(size), C.sizeof(size), 2))
            if size.count != 2:
                raise AdmissionError('unexpected approved plan ACE count')
            aces = []
            for i in range(size.count):
                ptr = C.c_void_p()
                self.check(self.GetAce(dacl, i, C.byref(ptr)))
                header = C.string_at(ptr, 8)
                if header[0] != 0 or int.from_bytes(header[2:4], 'little') < 16:
                    raise AdmissionError('unexpected approved plan ACE')
                aces.append((header[0], header[1], int.from_bytes(header[4:8], 'little'),
                             self.sid_text(ptr.value + 8)))
            verify_custody(self.sid_text(owner), (control.value & 0x1004) == 0x1004,
                           aces, directory=directory)
        finally:
            self.LocalFree(sd)

    def read_plan(self, handle, info):
        size = (info.size_high << 32) | info.size_low
        if not 0 < size <= MAX_PLAN_BYTES:
            raise AdmissionError('approved plan size refused')
        data = bytearray()
        while len(data) < size:
            n = min(65536, size - len(data))
            buf, count = C.create_string_buffer(n), W.DWORD()
            self.check(self.ReadFile(handle, buf, n, C.byref(count), None))
            if not 0 < count.value <= n:
                raise AdmissionError('approved plan read refused')
            data.extend(buf.raw[:count.value])
        return bytes(data)


def load_protected_plan(root, approved_digest):
    if type(approved_digest) is not str or not re.fullmatch('[a-f0-9]{64}', approved_digest):
        raise AdmissionError('explicit approved digest required')
    api = _FileApi()
    if api.process_sid() != winpipe.SYSTEM_SID:
        raise AdmissionError('trusted SYSTEM service required')
    return _read_protected_plan(api, root, approved_digest)


def check_provisioned_plan(root, approved_digest):
    """Administrator-only, read-only preflight; never starts the service."""
    admin = C.WinDLL('shell32', use_last_error=True).IsUserAnAdmin
    admin.argtypes = []
    admin.restype = W.BOOL
    if not admin() or Path(root).name != 'NyxSentinel':
        raise AdmissionError('production provisioning administrator required')
    return _read_protected_plan(_FileApi(), root, approved_digest)


def _read_protected_plan(api, root, approved_digest):
    if type(approved_digest) is not str or not re.fullmatch('[a-f0-9]{64}', approved_digest):
        raise AdmissionError('explicit approved digest required')
    parent = api.program_files()
    root = Path(root)
    if root.parent != parent or not re.fullmatch(r'NyxSentinel(?:StatusFixture_[0-9a-f]{32})?', root.name):
        raise AdmissionError('fixed approved plan directory required')
    # Program Files itself is the OS-administered trust anchor; do not follow a
    # junction there or at the protected service directory or its plan file.
    with api.open_object(parent, directory=True):
        with api.open_object(root, directory=True) as (directory, _):
            api.check_custody(directory, directory=True)
            with api.open_object(root / PLAN_NAME, directory=False) as (handle, info):
                api.check_custody(handle, directory=False)
                plan = decode_plan(api.read_plan(handle, info))
                if not secrets.compare_digest(plan.digest, approved_digest):
                    raise AdmissionError('approved plan digest mismatch')
    return plan
