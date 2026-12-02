"""Exercise monitor-only Windows source payload on a Linux lower-UID GUI.
This does NOT test PyInstaller, Windows token APIs, installer or Windows GUI.
No elevation, installation, network requests or firewall operations.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
VERSION = tomllib.loads((ROOT / 'pyproject.toml').read_text())['project']['version']


def main():
    if sys.platform != 'linux' or os.geteuid() != 0:
        raise SystemExit('requires existing controlled root Linux test container; do not elevate')
    with tempfile.TemporaryDirectory(prefix='ns-win-stage-') as temp:
        work = Path(temp); work.chmod(0o755)
        stage = work / 'stage'
        subprocess.run([sys.executable, str(ROOT / 'packaging/windows/build_preview.py'), str(stage), '--stage-only'], check=True, timeout=10)
        home = work / 'home'; home.mkdir(); os.chown(home, 65534, 65534); home.chmod(0o700)
        code = '''import importlib.util, sys, tkinter as tk
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from nyx_sentinel import __version__
from nyx_sentinel.gui import Dashboard, NAV
from nyx_sentinel.monitor import collect_connections
assert __version__ == sys.argv[2]
assert Path(sys.modules['nyx_sentinel'].__file__).is_relative_to(Path(sys.argv[1]))
for name in ('review_client', 'review_service', 'windows_review', 'service_admission', 'lab_control', '__main__'):
    assert importlib.util.find_spec('nyx_sentinel.' + name) is None, name
r = tk.Tk(); d = Dashboard(r)
assert d._app_icon is not None
for light in (False, True):
    if light: d._toggle_theme()
    for _, page in NAV:
        d._navigate(page); r.update()
        assert d.page == page and d.stat_blocks.get() == '—'
        if page == 'about':
            assert d.review_button.cget('state') == 'disabled'
assert d.review_endpoint is None and d.history_store is None
try:
    collect_connections()
except RuntimeError as e:
    assert 'OS denied' in str(e), e
r.update(); d.exit()
print('PASS: 12 staged GUI view/theme combinations, absent service entrypoints, disabled review, history off, passive monitor and clean exit')
'''
        env = {**os.environ, 'HOME': str(home), 'XDG_DATA_HOME': str(home / 'data'), 'XDG_CONFIG_HOME': str(home / 'config')}
        result = subprocess.run(['xvfb-run', '-a', sys.executable, '-I', '-c', code, str(stage), VERSION],
                                user=65534, group=65534, extra_groups=[], cwd=home, env=env,
                                capture_output=True, text=True, timeout=45, check=True)
        print(result.stdout.strip())
        if result.stderr: print(result.stderr, file=sys.stderr)
        print('Linux source stage only; Windows launcher, frozen binary and installer NOT RUN.')


if __name__ == '__main__':
    main()
