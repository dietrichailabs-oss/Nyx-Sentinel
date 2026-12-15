#!/usr/bin/env python3
"""Build a monitor-only amd64 DEB; does not install, elevate or change rules."""
from __future__ import annotations
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib

SOURCE = Path(__file__).resolve().parents[2]
PACKAGE = 'nyx-sentinel-preview'
# Explicit user-space allowlist: no native helpers, service entrypoints, or fakes.
MODULES = ('__init__', '__main__', 'countries_data', 'country', 'enforcement',
           'feeds', 'gui', 'history', 'lab_control', 'monitor', 'observations',
           'policy', 'policy_preflight', 'ranges', 'review_broker', 'review_client', 'service_admission', 'review_wire',
           'window_chrome', 'linux_endpoint_review', 'linux_network_events')
ASSETS = ('sentinel_banner.png', 'sentinel_icon.ico', 'sentinel_icon.png')


def copy_file(src: Path, dest: Path, mode: int = 0o644):
    if src.is_symlink() or not src.is_file():
        raise ValueError(f'not a regular source file: {src}')
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dest)
    dest.chmod(mode)


def build(output: Path, *, epoch: int):
    version = tomllib.loads((SOURCE / 'pyproject.toml').read_text())['project']['version']
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
        raise ValueError('unexpected package version')
    if type(epoch) is not int or not 0 <= epoch <= 2**31 - 1:
        raise ValueError('invalid reproducibility epoch')
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    target = output / f'{PACKAGE}_{version}-5_amd64.deb'
    if target.exists():
        raise FileExistsError(f'refusing to overwrite {target}')
    dpkg = shutil.which('dpkg-deb')
    if not dpkg:
        raise RuntimeError('dpkg-deb required')
    with tempfile.TemporaryDirectory(prefix='ns-deb-', dir=output) as work:
        staging = Path(work) / 'root'
        staging.mkdir(mode=0o755)
        meta = staging / 'DEBIAN'
        meta.mkdir(mode=0o755)
        app = staging / 'usr/lib' / PACKAGE / 'nyx_sentinel'
        for mod in MODULES:
            copy_file(SOURCE / 'nyx_sentinel' / (mod + '.py'), app / (mod + '.py'))
        for asset in ASSETS:
            copy_file(SOURCE / 'nyx_sentinel/assets' / asset, app / 'assets' / asset)
        local = SOURCE / 'packaging/linux'
        copy_file(local / PACKAGE, staging / 'usr/bin' / PACKAGE, 0o755)
        copy_file(local / (PACKAGE + '.desktop'), staging / 'usr/share/applications' / (PACKAGE + '.desktop'))
        copy_file(SOURCE / 'nyx_sentinel/assets/sentinel_icon.png',
                  staging / 'usr/share/pixmaps' / (PACKAGE + '.png'))
        doc = staging / 'usr/share/doc' / PACKAGE
        copy_file(local / 'copyright', doc / 'copyright')
        copy_file(local / 'INSTALL.md', doc / 'INSTALL.md')
        for src, name in (('LICENSE', 'LICENSE'), ('EULA.txt', 'EULA.txt'), ('USER-GUIDE.md', 'README.md'),
                          ('docs/DEPENDENCIES.md', 'DEPENDENCIES.md')):
            copy_file(SOURCE / src, doc / name)
        size = (sum(p.stat().st_size for p in staging.rglob('*') if p.is_file()) + 1023) // 1024
        control = meta / 'control'
        control.write_text(f'''Package: {PACKAGE}
Version: {version}-5
Section: net
Priority: optional
Architecture: amd64
Maintainer: Dietrich AI Labs
Depends: python3 (>= 3.11), python3-tk, python3-psutil (>= 5.9), iproute2
Installed-Size: {size}
Description: Nyx Sentinel monitor-only engineering preview
 Local network observation, list inspection and inactive policy previews.
 No firewall enforcement, privileged service or native helper included.
 Not a public release candidate.
''', encoding='utf-8')
        control.chmod(0o644)
        # Normalize directory permissions and all timestamps regardless of umask.
        for path in sorted(staging.rglob('*'), reverse=True):
            if path.is_dir():
                path.chmod(0o755)
            os.utime(path, (epoch, epoch))
        staging.chmod(0o755)
        os.utime(staging, (epoch, epoch))
        temporary = Path(work) / 'artifact.deb'
        env = {**os.environ, 'SOURCE_DATE_EPOCH': str(epoch)}
        subprocess.run([dpkg, '--root-owner-group', '-Zxz', '-z6', '--build',
                        str(staging), str(temporary)], env=env, check=True)
        # Exclusive publication; do not replace an existing checkpoint.
        os.link(temporary, target)
    return target


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--epoch', type=int, required=True)
    args = parser.parse_args()
    print(build(args.output, epoch=args.epoch))


if __name__ == '__main__':
    main()
