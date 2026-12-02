#!/usr/bin/env python3
"""Build opt-in review-only service package; never install or start it."""
from pathlib import Path
import argparse
import os
import shutil
import subprocess
import tempfile
import tomllib
import re

SOURCE = Path(__file__).resolve().parents[3]
LOCAL = Path(__file__).resolve().parent
PACKAGE = 'nyx-sentinel-review-preview'
MODULES = ('__init__', 'enforcement', 'lab_control', 'policy', 'ranges',
           'review_broker', 'review_service', 'service_admission', 'review_wire')


def copy(src, dest):
    if not src.is_file() or src.is_symlink():
        raise ValueError(f'not a regular source: {src}')
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dest)
    dest.chmod(0o644)


def build(output, epoch):
    version = tomllib.loads((SOURCE / 'pyproject.toml').read_text())['project']['version']
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version) or type(epoch) is not int or not 0 <= epoch <= 2**31 - 1:
        raise ValueError('invalid package version/epoch')
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    target = output / f'{PACKAGE}_{version}-1_amd64.deb'
    if target.exists():
        raise FileExistsError(target)
    dpkg = shutil.which('dpkg-deb')
    if not dpkg:
        raise RuntimeError('dpkg-deb required')
    with tempfile.TemporaryDirectory(prefix='ns-review-deb-', dir=output) as work:
        staging = Path(work) / 'root'
        meta = staging / 'DEBIAN'
        meta.mkdir(parents=True)
        app = staging / 'usr/lib' / PACKAGE
        for mod in MODULES:
            copy(SOURCE / 'nyx_sentinel' / (mod + '.py'), app / 'nyx_sentinel' / (mod + '.py'))
        copy(LOCAL / 'entry.py', app / 'entry.py')
        copy(LOCAL / (PACKAGE + '.service'), staging / 'usr/lib/systemd/system' / (PACKAGE + '.service'))
        copy(LOCAL / 'README.md', staging / 'usr/share/doc' / PACKAGE / 'README.md')
        copy(LOCAL.parent / 'copyright', staging / 'usr/share/doc' / PACKAGE / 'copyright')
        size = (sum(p.stat().st_size for p in staging.rglob('*') if p.is_file()) + 1023) // 1024
        (meta / 'control').write_text(f'''Package: {PACKAGE}
Version: {version}-1
Section: net
Priority: optional
Architecture: amd64
Maintainer: Dietrich AI Labs
Depends: python3 (>= 3.11), systemd
Installed-Size: {size}
Description: Nyx Sentinel inactive review service engineering preview
 Manual administrator-provisioned authenticated local review only.
 No firewall activation, native adapter, automatic start or release approval.
''')
        (meta / 'control').chmod(0o644)
        for path in sorted(staging.rglob('*'), reverse=True):
            if path.is_dir():
                path.chmod(0o755)
            os.utime(path, (epoch, epoch))
        staging.chmod(0o755)
        os.utime(staging, (epoch, epoch))
        artifact = Path(work) / 'artifact.deb'
        subprocess.run([dpkg, '--root-owner-group', '-Zxz', '-z6', '--build', str(staging), str(artifact)],
                       check=True, env={**os.environ, 'SOURCE_DATE_EPOCH': str(epoch)})
        os.link(artifact, target)
    return target


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('output', type=Path)
    p.add_argument('--epoch', type=int, required=True)
    args = p.parse_args()
    print(build(args.output, args.epoch))
