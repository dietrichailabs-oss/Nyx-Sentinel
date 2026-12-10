# PyInstaller 6.x; executed only on the controlled native Windows build host.
from pathlib import Path
root = Path(SPECPATH)
assets = root / 'nyx_sentinel' / 'assets'
excluded = ['nyx_sentinel.__main__',
            'nyx_sentinel.lab_control', 'nyx_sentinel.review_broker',
            'nyx_sentinel.review_client', 'nyx_sentinel.review_service',
            'nyx_sentinel.service_admission',
            'nyx_sentinel.windows_review', 'nyx_sentinel.lifecycle_sim',
            'nyx_sentinel.async_lifecycle_sim',
            'nyx_sentinel.native_desktop', 'nyx_sentinel.native_lab_client',
            'nyx_sentinel.windows_country_lab', 'nyx_sentinel.windows_country_desktop']
a = Analysis([str(root / 'desktop_entry.py')], pathex=[str(root)],
             binaries=[], datas=[(str(assets / f), 'nyx_sentinel/assets') for f in
             ('sentinel_banner.png', 'sentinel_icon.ico', 'sentinel_icon.png')],
             hiddenimports=['psutil'], hookspath=[], runtime_hooks=[], excludes=excluded)
# Ensure no unlisted application module entered analysis from an ambient install.
allowed = {p.stem for p in (root / 'nyx_sentinel').glob('*.py')}
allowed_names = {'nyx_sentinel'} | {'nyx_sentinel.' + x for x in allowed if x != '__init__'}
for name, source, kind in a.pure:
    if name == 'nyx_sentinel' or name.startswith('nyx_sentinel.'):
        if name not in allowed_names or not Path(source).resolve().is_relative_to(root.resolve()):
            raise RuntimeError('Unexpected application module: ' + name)
required = {'nyx_sentinel.country', 'nyx_sentinel.enforcement', 'nyx_sentinel.gui',
            'nyx_sentinel.policy_preflight', 'nyx_sentinel.windows_status', 'nyx_sentinel.review_wire', 'nyx_sentinel.winpipe'}
if not required.issubset({name for name, source, kind in a.pure}):
    raise RuntimeError('Required monitor-only desktop import missing from bundle analysis')
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name='NyxSentinelPreview',
          console=False, debug=False, strip=False, upx=False,
          uac_admin=False, uac_uiaccess=False, icon=str(assets / 'sentinel_icon.ico'))
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False,
               name='NyxSentinelPreview')
