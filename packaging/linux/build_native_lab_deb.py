#!/usr/bin/env python3
"""Build a separate, inactive engineering-only native lab DEB.

No host service, maintainer scripts, desktop menu, PATH launcher or
automatic activation. Installed files are usable only with the original
explicit disposable-host launcher and unchanged native isolation guard.
"""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib

SOURCE = Path(__file__).resolve().parents[2]
PACKAGE = 'nyx-sentinel-native-lab'
APP = ('__init__', 'enforcement', 'lab_control', 'policy', 'ranges',
       'review_broker', 'review_client', 'review_service', 'service_admission', 'review_wire',
       'native_lab_client', 'native_desktop', 'country', 'countries_data', 'linux_network_events',
       'gui', 'feeds', 'history', 'monitor', 'observations', 'policy_preflight', 'window_chrome')
ASSETS = ('sentinel_banner.png', 'sentinel_icon.ico', 'sentinel_icon.png')
NATIVE = ('authenticated_trial', 'drop_counters', 'kernel_table_inventory',
          'lab_trial', 'table_inventory', 'traffic_lab')


def build(output, epoch):
    version = tomllib.loads((SOURCE / 'pyproject.toml').read_text())['project']['version']
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
        raise ValueError('invalid version')
    if not 0 <= epoch <= 2**31 - 1:
        raise ValueError('invalid epoch')
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    target = output / f'{PACKAGE}_{version}-2_amd64.deb'
    if target.exists():
        raise FileExistsError(target)
    with tempfile.TemporaryDirectory(prefix='ns-native-deb-', dir=output) as temp:
        stage = Path(temp) / 'root'
        app = stage / 'usr/lib' / PACKAGE
        def copy(rel, dest, mode=0o644):
            src = SOURCE / rel
            if src.is_symlink() or not src.is_file():
                raise ValueError('nonregular source: ' + rel)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
            dest.chmod(mode)
        for mod in APP:
            rel = f'nyx_sentinel/{mod}.py'
            copy(rel, app / rel)
        for asset in ASSETS:
            rel = f'nyx_sentinel/assets/{asset}'
            copy(rel, app / rel)
        for mod in NATIVE:
            rel = f'native/linux/{mod}.py'
            copy(rel, app / rel)
        rel = 'tools/linux_native_acceptance.sh'
        copy(rel, app / rel, 0o755)
        doc = stage / 'usr/share/doc' / PACKAGE
        copy('LICENSE', doc / 'LICENSE')
        copy('EULA.txt', doc / 'EULA.txt')
        copy('USER-GUIDE.md', doc / 'USER-GUIDE.md')
        copy('docs/DESKTOP_NATIVE_LAB.md', doc / 'DESKTOP_NATIVE_LAB.md')
        copy('packaging/linux/copyright', doc / 'copyright')
        copy('packaging/linux/NATIVE-LAB.md', doc / 'README.md')
        meta = stage / 'DEBIAN'
        meta.mkdir()
        (meta / 'control').write_text(f"""Package: {PACKAGE}
Version: {version}-2
Section: net
Priority: optional
Architecture: amd64
Maintainer: Dietrich AI Labs
Depends: python3 (>= 3.11), nftables, iproute2, util-linux, python3-tk, python3-psutil (>= 5.9), xvfb, xauth
Description: Nyx Sentinel isolated native engineering lab
 Inactive test payload only. No installed service or production activation.
 Explicit disposable host authorization and existing isolation required.
""", encoding='utf-8')
        for path in sorted(stage.rglob('*'), reverse=True):
            if path.is_dir():
                path.chmod(0o755)
            elif path == meta / 'control':
                path.chmod(0o644)
            os.utime(path, (epoch, epoch))
        stage.chmod(0o755)
        os.utime(stage, (epoch, epoch))
        result = Path(temp) / 'package.deb'
        subprocess.run(['dpkg-deb', '--root-owner-group', '-Zxz', '-z6',
                        '--build', str(stage), str(result)], check=True,
                       env={**os.environ, 'SOURCE_DATE_EPOCH': str(epoch)})
        os.link(result, target)
    return target


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--epoch', type=int, required=True)
    args = parser.parse_args()
    print(build(args.output, args.epoch))
