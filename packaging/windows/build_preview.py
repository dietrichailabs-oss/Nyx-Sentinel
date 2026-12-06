"""Stage and optionally build a non-elevated monitor-only Windows preview.
No downloads, installs, signing, elevation, or firewall operations.
"""
from __future__ import annotations
import argparse
import hashlib
from importlib import metadata
import json
from pathlib import Path
import platform
import re
import shutil
import struct
import stat
import subprocess
import sys
import tomllib

SOURCE = Path(__file__).resolve().parents[2]
APP = 'NyxSentinelPreview'
MODULES = ('__init__', 'countries_data', 'country', 'enforcement', 'feeds', 'gui', 'history',
           'monitor', 'observations', 'policy', 'ranges', 'window_chrome',
           'review_wire', 'winpipe', 'windows_status', 'outbound_pilot', 'pilot_build')
ASSETS = ('sentinel_banner.png', 'sentinel_icon.ico', 'sentinel_icon.png')
RECIPE = ('desktop_entry.py', 'desktop.spec', 'installer.iss', 'INSTALL.md')


def plain_stat(path):
    # Windows directory junctions and other reparse points are not necessarily
    # symlinks. Never traverse them or hash their targets as package members.
    info = path.lstat()
    if path.is_symlink() or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError(f'link or reparse point forbidden: {path}')
    return info


def copy_regular(src, dst):
    if not stat.S_ISREG(plain_stat(src).st_mode):
        raise ValueError(f'not a regular file: {src}')
    dst.parent.mkdir(parents=True, exist_ok=True)
    with src.open('rb') as source, dst.open('xb') as target:
        shutil.copyfileobj(source, target)


def inventory(root):
    result = {}
    if not stat.S_ISDIR(plain_stat(root).st_mode):
        raise ValueError('inventory root must be a plain directory')

    def visit(directory):
        for p in sorted(directory.iterdir()):
            info = plain_stat(p)
            if stat.S_ISREG(info.st_mode):
                result[p.relative_to(root).as_posix()] = digest(p)
            elif stat.S_ISDIR(info.st_mode):
                visit(p)
            else:
                raise ValueError(f'unsupported file: {p}')

    visit(root)
    return dict(sorted(result.items()))


def digest(p):
    with p.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def verify_installer_bundle(root, tested, license_file, readme_file):
    """Bind the preview installer payload to the exact previously tested bundle.

    Only the two documented distribution text files may be added after smoke.
    Never accept a newly measured executable/dependency inventory as the baseline.
    """
    if type(tested) is not dict or not tested or {'LICENSE', 'README.txt'} & tested.keys():
        raise ValueError('invalid tested bundle inventory')
    for item in (license_file, readme_file):
        if not stat.S_ISREG(plain_stat(item).st_mode):
            raise ValueError('expected plain distribution text file')
    expected = {**tested, 'LICENSE': digest(license_file), 'README.txt': digest(readme_file)}
    if inventory(root) != expected:
        raise ValueError('installer bundle differs from tested payload')
    return expected


def version(source):
    v = tomllib.loads((source / 'pyproject.toml').read_text(encoding='utf-8'))['project']['version']
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', v):
        raise ValueError('invalid version')
    return v


def write_json(path, value):
    with path.open('x', encoding='utf-8') as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write('\n')


def stage(source, dest):
    v = version(source)
    dest.mkdir(parents=False, exist_ok=False)
    for name in MODULES:
        rel = Path('nyx_sentinel') / (name + '.py')
        copy_regular(source / rel, dest / rel)
    for name in ASSETS:
        rel = Path('nyx_sentinel/assets') / name
        copy_regular(source / rel, dest / rel)
    for name in RECIPE:
        copy_regular(source / 'packaging/windows' / name, dest / name)
    copy_regular(source / 'LICENSE', dest / 'LICENSE')
    (dest / 'version.iss').write_text(f'#define AppVersion "{v}"\n', encoding='ascii')
    write_json(dest / 'source-manifest.json', {'version': v, 'mode': 'MONITOR_ONLY', 'files': inventory(dest)})
    return dest


def require_native():
    if sys.platform != 'win32' or platform.machine().lower() not in ('amd64', 'x86_64') or struct.calcsize('P') != 8:
        raise RuntimeError('native x64 Windows Python is required; use --stage-only elsewhere')
    if sys.version_info < (3, 11):
        raise RuntimeError('Python 3.11+ required')
    import tkinter
    import psutil
    versions = {name: metadata.version(name) for name in ('pyinstaller', 'psutil', 'pyinstaller-hooks-contrib')}
    if versions['pyinstaller'].split('.')[0] != '6':
        raise RuntimeError('reviewed build recipe targets PyInstaller 6.x')
    return {**versions, 'python': sys.version, 'tk': tkinter.TkVersion, 'platform': platform.platform()}


def verify_x64_pe(path):
    # Header sanity only, not signature or executable behavior verification.
    with path.open('rb') as f:
        head = f.read(64)
        if len(head) != 64 or head[:2] != b'MZ':
            raise ValueError('missing DOS executable header')
        offset = struct.unpack_from('<I', head, 60)[0]
        if not 64 <= offset <= 1024 * 1024:
            raise ValueError('unexpected PE header offset')
        f.seek(offset)
        pe = f.read(26)
    if len(pe) != 26 or pe[:4] != b'PE\0\0' or struct.unpack_from('<H', pe, 4)[0] != 0x8664 or struct.unpack_from('<H', pe, 24)[0] != 0x20b:
        raise ValueError('expected x64 PE32+ executable')


def build(dest, compiler, notices):
    versions = require_native()
    compiler = compiler.resolve(strict=True)
    if not compiler.is_file() or compiler.name.lower() != 'iscc.exe':
        raise ValueError('explicit trusted Inno Setup ISCC.exe required')
    if not stat.S_ISDIR(plain_stat(notices).st_mode):
        raise ValueError('reviewed third-party notices directory required')
    notices = notices.resolve(strict=True)
    if dest.resolve().is_relative_to(notices):
        raise ValueError('output must be outside the notices directory')
    notice_inventory = inventory(notices)
    if not notice_inventory:
        raise ValueError('reviewed third-party notices directory is empty')
    # Refuse non-notice payloads before starting the expensive native build.
    for _ in notice_bytes(notices, notice_inventory):
        pass
    stage(SOURCE, dest)
    subprocess.run([sys.executable, '-I', '-m', 'PyInstaller', '--clean', '--noconfirm',
                    '--distpath', str(dest / 'bundle'), '--workpath', str(dest / 'work'),
                    str(dest / 'desktop.spec')], cwd=dest, timeout=1800, check=True)
    app = dest / 'bundle' / APP
    verify_x64_pe(app / (APP + '.exe'))
    frozen_inventory = inventory(app)
    copy_regular(dest / 'LICENSE', app / 'LICENSE')
    copy_regular(dest / 'INSTALL.md', app / 'README.txt')
    copy_status_notices(app, notices, notice_inventory)
    expected = {**frozen_inventory, 'LICENSE': digest(dest / 'LICENSE'),
                'README.txt': digest(dest / 'INSTALL.md'),
                **{f'ThirdPartyNotices/{rel}': sha for rel, sha in notice_inventory.items()}}
    app_inventory = inventory(app)
    if app_inventory != expected:
        raise ValueError('desktop payload changed while adding distribution text')
    subprocess.run([str(compiler), str(dest / 'installer.iss')], cwd=dest, timeout=900, check=True)
    installer = dest / 'installer' / f'{APP}-{version(SOURCE)}-Windows-x64-Setup.exe'
    if not installer.is_file() or installer.stat().st_size == 0:
        raise RuntimeError('expected installer not produced')
    if inventory(app) != app_inventory:
        raise RuntimeError('bundle changed during installer build')
    write_json(dest / 'build-manifest.json', {'mode': 'MONITOR_ONLY', 'versions': versions,
               'compiler_sha256': digest(compiler), 'source_manifest_sha256': digest(dest / 'source-manifest.json'),
               'bundle_files': app_inventory, 'installer': {'file': installer.name, 'sha256': digest(installer)},
               'notice_files': notice_inventory, 'notice_review': 'NOT VERIFIED',
               'native_acceptance': 'NOT RUN', 'release': 'BLOCKED'})
    return installer



def notice_bytes(notices, expected):
    """Yield only bounded, hash-verified plain-text distribution notices."""
    if not expected or len(expected) > 256:
        raise ValueError('nonempty bounded status notices required')
    if inventory(notices) != expected:
        raise ValueError('status notices changed before copy')
    for rel, sha in expected.items():
        path = Path(rel)
        if any(not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', part)
               or part.endswith('.') for part in path.parts):
            raise ValueError('invalid status notice filename')
        if path.suffix.lower() not in ('', '.txt', '.md', '.rst'):
            raise ValueError('status notices must be plain text')
        src = notices / path
        if not stat.S_ISREG(plain_stat(src).st_mode) or not 0 < src.stat().st_size <= 2 * 1024 * 1024:
            raise ValueError('status notice size refused')
        raw = src.read_bytes()
        if len(raw) > 2 * 1024 * 1024 or hashlib.sha256(raw).hexdigest() != sha:
            raise ValueError('status notice changed during copy')
        content = raw.decode('utf-8-sig')
        if any(ord(ch) < 32 and ch not in '\r\n\t' for ch in content):
            raise ValueError('status notice is not plain text')
        yield path, raw
    if inventory(notices) != expected:
        raise ValueError('status notice inventory changed')


def copy_status_notices(bundle, notices, expected):
    """Copy the exact plain-text inventory for either Windows package."""
    for path, raw in notice_bytes(notices, expected):
        target = bundle / 'ThirdPartyNotices' / path
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open('xb') as stream:
            stream.write(raw)
    if inventory(bundle / 'ThirdPartyNotices') != expected:
        raise ValueError('status notice inventory changed')
    return expected


def build_status(dest, source_commit, notices=None):
    """Build the separately provisioned status-only service, never install or run it."""
    if type(source_commit) is not str or not re.fullmatch(r'[a-f0-9]{40}', source_commit):
        raise ValueError('exact source commit required')
    versions = require_native()
    dest = dest.resolve()
    if dest.is_relative_to(SOURCE.resolve()):
        raise ValueError('status output must be outside source checkout')
    def git(*args):
        return subprocess.check_output(['git', '-C', str(SOURCE), *args],
                                       text=True, timeout=30).strip()
    if git('rev-parse', 'HEAD') != source_commit or git('status', '--porcelain', '--untracked-files=all'):
        raise ValueError('exact clean source checkout required')
    notice_inventory = None
    if notices is not None:
        if not stat.S_ISDIR(plain_stat(notices).st_mode):
            raise ValueError('reviewed status notices directory required')
        notices = notices.resolve(strict=True)
        if dest.is_relative_to(notices):
            raise ValueError('output must be outside the notices directory')
        notice_inventory = inventory(notices)
        if not notice_inventory:
            raise ValueError('reviewed status notices directory is empty')
    dest.mkdir(parents=False, exist_ok=False)
    spec = dest / 'spec'
    spec.mkdir()
    subprocess.run([sys.executable, '-I', '-m', 'PyInstaller', '--clean', '--noconfirm',
                    '--onedir', '--name', 'NyxSentinelStatus', '--paths', str(SOURCE),
                    '--distpath', str(dest), '--workpath', str(dest / 'work'),
                    '--specpath', str(spec),
                    str(SOURCE / 'packaging/windows/status_service_entry.py')],
                   cwd=SOURCE, timeout=1800, check=True)
    bundle = dest / 'NyxSentinelStatus'
    verify_x64_pe(bundle / 'NyxSentinelStatus.exe')
    copy_regular(SOURCE / 'LICENSE', bundle / 'LICENSE')
    if notice_inventory is not None:
        copy_status_notices(bundle, notices, notice_inventory)
    files = inventory(bundle)
    if 'approved-plan.json' in files or 'NyxSentinelPreview.exe' in files:
        raise ValueError('status bundle must not include a plan or desktop executable')
    # Keep administrator tooling outside both the executable bundle and GUI.
    admin = dest / 'status-admin'
    for name in ('status_provision.ps1', 'INSTALL.md'):
        copy_regular(SOURCE / 'packaging/windows' / name, admin / name)
    copy_regular(SOURCE / 'LICENSE', admin / 'LICENSE')
    admin_files = inventory(admin)
    if git('rev-parse', 'HEAD') != source_commit or git('status', '--porcelain', '--untracked-files=all'):
        raise ValueError('source checkout changed during build')
    receipt = dest / 'status-service-build.json'
    write_json(receipt, {'mode': 'STATUS_ONLY', 'source_commit': source_commit,
                         'files': files, 'administrator_files': admin_files,
                         'versions': versions,
                         'notice_files': notice_inventory or {},
                         'notice_review': 'NOT VERIFIED' if notice_inventory else 'NOT PROVIDED',
                         'release': 'BLOCKED'})
    return receipt


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('output', type=Path, help='new, absent directory with existing parent')
    modes = p.add_mutually_exclusive_group()
    modes.add_argument('--stage-only', action='store_true')
    modes.add_argument('--status-only', action='store_true')
    p.add_argument('--source-commit', help='exact reviewed commit for status-only build')
    p.add_argument('--iscc', type=Path)
    p.add_argument('--notices', type=Path)
    args = p.parse_args()
    dest = args.output.absolute()
    if args.status_only:
        if args.iscc or not args.source_commit:
            p.error('status-only requires --source-commit; no compiler option')
        print(build_status(dest, args.source_commit, args.notices))
        return
    if args.source_commit:
        p.error('--source-commit requires --status-only')
    if args.stage_only:
        if args.iscc or args.notices:
            p.error('compiler/notices not used for stage-only')
        print(stage(SOURCE, dest))
    else:
        if args.iscc is None or args.notices is None:
            p.error('explicit --iscc and --notices required for native build')
        print(build(dest, args.iscc, args.notices))


if __name__ == '__main__':
    main()
