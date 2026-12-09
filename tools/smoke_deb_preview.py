"""Build/extract a monitor-only DEB and exercise its payload without installing.
Requires dpkg-deb, an already-root controlled Linux environment for the lower
UID cases, Xvfb, Tk, and psutil in the invoking test interpreter. No elevation,
apt, package-manager writes, or firewall mutations are performed.
"""
from pathlib import Path
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import tarfile
import tomllib
import io

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = 'nyx-sentinel-preview'
EPOCH = '1795996800'
VERSION = tomllib.loads((ROOT / 'pyproject.toml').read_text())['project']['version']


def call(args, **kwargs):
    return subprocess.run([str(a) for a in args], text=True, capture_output=True,
                          timeout=45, check=True, **kwargs)


def main():
    if sys.platform != 'linux' or os.geteuid() != 0:
        raise SystemExit('requires existing authorized root Linux test container; do not elevate')
    uid = gid = 65534
    with tempfile.TemporaryDirectory(prefix='ns-deb-smoke-') as temp:
        work = Path(temp); work.chmod(0o755)
        def build(dest):
            call([sys.executable, ROOT / 'packaging/linux/build_deb.py', dest, '--epoch', EPOCH])
            return next(dest.glob('*.deb'))
        first = build(work / 'one'); second = build(work / 'two')
        assert first.read_bytes() == second.read_bytes()
        print('PASS 1: two independently staged builds byte-identical:', hashlib.sha256(first.read_bytes()).hexdigest())
        meta = work / 'control'; call(['dpkg-deb', '-e', first, meta])
        assert {p.name for p in meta.iterdir()} == {'control'}
        fields = call(['dpkg-deb', '-f', first]).stdout
        assert 'Package: nyx-sentinel-preview\n' in fields and 'Architecture: amd64\n' in fields
        assert 'Depends: python3 (>= 3.11), python3-tk, python3-psutil (>= 5.9), iproute2\n' in fields
        assert f'Version: {VERSION}-3\n' in fields
        print('PASS 2: explicit distro dependencies; no maintainer scripts or triggers')
        result = subprocess.run(['dpkg-deb', '--fsys-tarfile', str(first)], capture_output=True, check=True, timeout=15)
        with tarfile.open(fileobj=io.BytesIO(result.stdout)) as tar:
            members = tar.getmembers()
            assert all(m.uid == m.gid == 0 and not m.mode & 0o7022 and (m.isfile() or m.isdir()) for m in members)
            files = {m.name.lstrip('./') for m in members if m.isfile()}
            assert all(p.startswith(('usr/lib/nyx-sentinel-preview/nyx_sentinel/', 'usr/share/doc/nyx-sentinel-preview/')) or p in {
                'usr/bin/nyx-sentinel-preview', 'usr/share/applications/nyx-sentinel-preview.desktop',
                'usr/share/pixmaps/nyx-sentinel-preview.png'} for p in files)
            assert all(not any(x in p for x in ('review_service.py', 'windows_review.py', 'winpipe.py', 'lifecycle_sim.py', '__pycache__')) for p in files)
            assert {m.name.lstrip('./') for m in members if m.isfile() and m.mode & 0o111} == {'usr/bin/nyx-sentinel-preview'}
        print('PASS 3: root-owned normal files, restricted payload, no native/service executable or special mode')
        stage = work / 'stage'; call(['dpkg-deb', '-x', first, stage])
        doc = stage / 'usr/share/doc' / PACKAGE
        for source, packaged in (('EULA.txt', 'EULA.txt'), ('LICENSE', 'LICENSE'), ('USER-GUIDE.md', 'README.md')):
            assert (ROOT / source).read_bytes() == (doc / packaged).read_bytes()
        launcher = stage / 'usr/bin' / PACKAGE
        desktop = stage / 'usr/share/applications' / (PACKAGE + '.desktop')
        assert 'Exec=/usr/bin/nyx-sentinel-preview gui' in desktop.read_text()
        assert 'Icon=nyx-sentinel-preview' in desktop.read_text()
        assert (stage / 'usr/share/pixmaps/nyx-sentinel-preview.png').is_file()
        print('PASS 4: extracted desktop entry, executable path and icon agree')
        home = work / 'home'; home.mkdir(); os.chown(home, uid, gid); home.chmod(0o700)
        # A poisoned user import path should not be used by the isolated launcher.
        poison = home / 'nyx_sentinel'; poison.mkdir(); (poison / '__init__.py').write_text('raise RuntimeError("poison")')
        env = {**os.environ, 'HOME': str(home), 'XDG_DATA_HOME': str(home / 'data'),
               'XDG_CONFIG_HOME': str(home / 'config'), 'PYTHONPATH': str(home),
               'PYTHONNOUSERSITE': '0'}
        def child(args):
            return call(args, user=uid, group=gid, extra_groups=[], cwd=home, env=env)
        denied = subprocess.run([str(launcher), '--help'], text=True, capture_output=True, timeout=5)
        assert denied.returncode != 0 and 'regular user' in denied.stderr
        print('PASS 5: actual launcher rejects root invocation')
        help_result = child([launcher, '--help'])
        assert 'engineering preview' in help_result.stdout and 'policy-preview' in help_result.stdout and 'lab-desktop' not in help_result.stdout
        fixture = home / 'test.cidr'; fixture.write_text('8.8.8.0/24\n'); fixture.chmod(0o644)
        check = json.loads(child([launcher, 'inspect', fixture]).stdout)
        assert check['status'] == 'validated; NOT enforced' and check['records'] == 1
        assert not (home / 'data').exists(), 'offline inspection unexpectedly wrote user data'
        print('PASS 6: actual system-Python launcher runs offline CLI under lower UID with poisoned import path ignored')
        # The system Python in this container lacks distro psutil. Exercise the
        # packaged GUI using the existing test interpreter; this is not an apt test.
        lib = stage / 'usr/lib' / PACKAGE
        code = '''import sys, tkinter as tk
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from nyx_sentinel import __version__
from nyx_sentinel.gui import Dashboard, NAV
from nyx_sentinel.monitor import collect_connections
assert __version__ == sys.argv[2]
assert Path(sys.modules['nyx_sentinel'].__file__).is_relative_to(Path(sys.argv[1]))
r = tk.Tk(); d = Dashboard(r)
assert d._app_icon is not None
for light in (False, True):
    if light: d._toggle_theme()
    for _, page in NAV:
        d._navigate(page); r.update()
        assert d.page == page and d.stat_blocks.get() == '—'
assert d.review_endpoint is None and d.history_store is None
try:
    collect_connections()
except RuntimeError as e:
    assert 'OS denied' in str(e), e
r.update(); d.exit()
print('12 packaged GUI navigation/theme cases, passive monitor call, clean exit')
'''
        gui = child(['xvfb-run', '-a', sys.executable, '-I', '-c', code, lib, VERSION])
        print('PASS 7: ' + gui.stdout.strip() + ' (alternate test interpreter, lower UID)')
        # Build collision must leave first package untouched.
        before = first.read_bytes()
        collision = subprocess.run([sys.executable, str(ROOT / 'packaging/linux/build_deb.py'), str(first.parent), '--epoch', EPOCH],
                                   capture_output=True, text=True, timeout=10)
        assert collision.returncode != 0 and first.read_bytes() == before
        print('PASS 8: builder refuses overwrite; original bytes preserved')
    print('8/8 DEB build/extract smoke cases PASS. No installation, elevation or firewall modification.')


if __name__ == '__main__':
    main()
