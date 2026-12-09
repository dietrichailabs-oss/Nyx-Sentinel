"""Source-level tests; no Windows, PyInstaller, Inno or firewall execution."""
import ast
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


build = load('ns_windows_build', ROOT / 'packaging/windows/build_preview.py')
entry = load('ns_windows_entry', ROOT / 'packaging/windows/desktop_entry.py')


class WindowsStagingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_stage_exact_module_set(self):
        stage = build.stage(ROOT, self.root / 'stage')
        self.assertEqual({p.stem for p in (stage / 'nyx_sentinel').glob('*.py')}, set(build.MODULES))
        self.assertEqual({p.name for p in (stage / 'nyx_sentinel/assets').iterdir()}, set(build.ASSETS))
        self.assertFalse(any(p.suffix.lower() in ('.exe', '.dll', '.sys') for p in stage.rglob('*')))

    def test_manifest_matches_staged_bytes_and_version(self):
        stage = build.stage(ROOT, self.root / 'stage')
        manifest = json.loads((stage / 'source-manifest.json').read_text())
        self.assertEqual(manifest['mode'], 'MONITOR_ONLY')
        self.assertEqual(manifest['version'], build.version(ROOT))
        actual = build.inventory(stage)
        actual.pop('source-manifest.json')
        self.assertEqual(manifest['files'], actual)
        self.assertEqual((stage / 'version.iss').read_text(), f'#define AppVersion "{manifest["version"]}"\n')

    def test_staging_reproducible(self):
        first = build.stage(ROOT, self.root / 'first')
        second = build.stage(ROOT, self.root / 'second')
        self.assertEqual(build.inventory(first), build.inventory(second))

    def test_installer_bundle_bound_to_tested_payload(self):
        bundle = self.root / 'bundle'
        bundle.mkdir()
        (bundle / 'app.exe').write_bytes(b'tested executable')
        tested = build.inventory(bundle)
        stage = build.stage(ROOT, self.root / 'stage')
        for name, source in build.DESKTOP_DOCS.items():
            (bundle / name).write_bytes((stage / source).read_bytes())
        self.assertEqual(build.verify_installer_bundle(bundle, tested, stage), build.inventory(bundle))
        for name in ('app.exe', *build.DESKTOP_DOCS):
            item = bundle / name
            original = item.read_bytes()
            item.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'differs from tested'):
                build.verify_installer_bundle(bundle, tested, stage)
            item.write_bytes(original)
        (bundle / 'extra.dll').write_bytes(b'unexpected')
        with self.assertRaisesRegex(ValueError, 'differs from tested'):
            build.verify_installer_bundle(bundle, tested, stage)
        with self.assertRaisesRegex(ValueError, 'invalid tested'):
            build.verify_installer_bundle(bundle, {}, stage)

    def test_installer_license_and_user_guide_are_exact(self):
        stage = build.stage(ROOT, self.root / 'stage')
        self.assertTrue((stage / 'EULA.txt').read_bytes().endswith((stage / 'LICENSE').read_bytes()))
        recipe = (stage / 'installer.iss').read_text(encoding='utf-8')
        self.assertIn('LicenseFile=EULA.txt', recipe.splitlines())
        self.assertIn('Nyx Sentinel User Guide', recipe)
        self.assertIn('## Use the app', (stage / 'USER-GUIDE.md').read_text(encoding='utf-8'))

    def test_existing_stage_not_overwritten(self):
        dest = self.root / 'stage'
        dest.mkdir()
        marker = dest / 'marker'
        marker.write_bytes(b'unchanged')
        with self.assertRaises(FileExistsError):
            build.stage(ROOT, dest)
        self.assertEqual(marker.read_bytes(), b'unchanged')
        self.assertEqual(list(dest.iterdir()), [marker])

    def test_copy_exclusive(self):
        src = self.root / 'source'; src.write_bytes(b'original')
        dest = self.root / 'dest'; dest.write_bytes(b'untouched')
        with self.assertRaises(FileExistsError):
            build.copy_regular(src, dest)
        self.assertEqual(dest.read_bytes(), b'untouched')

    def test_symlink_rejected(self):
        src = self.root / 'source'; src.write_bytes(b'original')
        link = self.root / 'link'
        if sys.platform != 'win32':
            link.symlink_to(src)
            with self.assertRaises(ValueError):
                build.copy_regular(link, self.root / 'dest')
            with self.assertRaises(ValueError):
                build.inventory(self.root)
        else:
            with patch.object(Path, 'is_symlink', return_value=True):
                with self.assertRaises(ValueError):
                    build.copy_regular(src, self.root / 'dest')
                with self.assertRaises(ValueError):
                    build.inventory(self.root)

    @unittest.skipUnless(sys.platform == 'win32', 'native Windows junction test')
    def test_native_junction_refused_before_traversal(self):
        target = self.root / 'outside'
        target.mkdir()
        (target / 'external.txt').write_text('not a bundle member')
        bundle = self.root / 'bundle'
        bundle.mkdir()
        junction = bundle / 'redirect'
        subprocess.run(['cmd.exe', '/d', '/c', 'mklink', '/J', str(junction), str(target)],
                       check=True, capture_output=True, timeout=15)
        try:
            self.assertFalse(junction.is_symlink())
            with patch.object(build, 'digest') as hash_file:
                with self.assertRaisesRegex(ValueError, 'reparse point'):
                    build.inventory(bundle)
                with self.assertRaisesRegex(ValueError, 'reparse point'):
                    build.inventory(junction)
                with self.assertRaisesRegex(ValueError, 'reparse point'):
                    build.copy_regular(junction, self.root / 'copy')
                hash_file.assert_not_called()
        finally:
            junction.rmdir()
        self.assertTrue((target / 'external.txt').is_file())

    def test_missing_or_file_inventory_root_refused(self):
        with self.assertRaises(FileNotFoundError):
            build.inventory(self.root / 'missing')
        item = self.root / 'file'
        item.write_bytes(b'not a directory')
        with self.assertRaisesRegex(ValueError, 'plain directory'):
            build.inventory(item)

    def test_wrong_platform_refused_before_staging(self):
        with patch.object(build.sys, 'platform', 'linux'):
            with self.assertRaisesRegex(RuntimeError, 'native x64 Windows'):
                build.build(self.root / 'stage', self.root / 'ISCC.exe', self.root / 'notices')
        self.assertFalse((self.root / 'stage').exists())

    def test_x64_pe_header_fixture(self):
        data = bytearray(90); data[:2] = b'MZ'; struct.pack_into('<I', data, 60, 64)
        data[64:68] = b'PE\0\0'; struct.pack_into('<H', data, 68, 0x8664); struct.pack_into('<H', data, 88, 0x20b)
        fixture = self.root / 'fixture'; fixture.write_bytes(data)
        build.verify_x64_pe(fixture)
        for offset, value in [(68, 0x14c), (88, 0x10b), (60, 2)]:
            bad = bytearray(data); struct.pack_into('<H', bad, offset, value); fixture.write_bytes(bad)
            with self.assertRaises(ValueError):
                build.verify_x64_pe(fixture)
        fixture.write_bytes(b'MZ')
        with self.assertRaises(ValueError):
            build.verify_x64_pe(fixture)

    def test_installer_per_user_no_activation_sections(self):
        text = (ROOT / 'packaging/windows/installer.iss').read_text()
        self.assertIn('PrivilegesRequired=lowest', text)
        self.assertIn('DefaultDirName={localappdata}', text)
        self.assertIn('RestartApplications=no', text)
        sections = {line.strip().lower() for line in text.splitlines() if line.strip().startswith('[')}
        self.assertEqual(sections, {'[setup]', '[files]', '[icons]'})
        self.assertIn('bundle\\NyxSentinelPreview\\*', text)

    def test_hosted_installer_lifecycle_is_restricted_and_separately_reported(self):
        script = (ROOT / 'tools/windows_desktop_smoke.ps1').read_text()
        workflow = (ROOT / '.github/workflows/windows-desktop-build.yml').read_text()
        for requirement in ('CreateRestrictedToken', 'GetTokenInformation(limited,20',
                            'CreateDesktopW', 'AssignProcessToJobObject',
                            'QueryInformationJobObject', 'KILL_ON_JOB_CLOSE',
                            '/NORESTART', 'Installed payload does not match built bundle',
                            'Installer lifecycle cleanup unconfirmed'):
            self.assertIn(requirement, script)
        self.assertIn('installer-lifecycle.json', workflow)
        self.assertIn('installed-desktop-smoke.json', workflow)
        self.assertIn("release='BLOCKED'", script)
        self.assertIn("firewall='NOT RUN'", script)

    def test_installed_smoke_uses_separate_empty_child_workspace(self):
        script = (ROOT / 'tools/windows_desktop_smoke.ps1').read_text()
        install = script.index("$installRoot=Join-Path $scratchPath 'installed'")
        child = script.index("$desktopScratch=Join-Path $scratchPath 'desktop-runtime'")
        create = script.index('New-Item -ItemType Directory -Path $desktopScratch')
        report = script.index("$report=Join-Path $desktopScratch 'desktop-smoke.json'")
        env = script.index('$env:LOCALAPPDATA=$desktopScratch')
        launch = script.index('::Run($exePath,$desktopScratch,$NativeStatus.IsPresent)')
        self.assertEqual(sorted([install, child, create, report, env, launch]),
                         [install, child, create, report, env, launch])
        self.assertIn("$env:NYX_SENTINEL_SMOKE_REPORT=$report", script[report:launch])
        self.assertIn('$env:LOCALAPPDATA=$scratchPath', script[launch:])

    def test_frozen_smoke_refuses_populated_workspace_without_importing_gui(self):
        (self.root / 'installed').mkdir()
        report = self.root / 'desktop-smoke.json'
        with patch.dict(entry.os.environ, {
            'RUNNER_ENVIRONMENT': 'github-hosted',
            'LOCALAPPDATA': str(self.root),
            'NYX_SENTINEL_SMOKE_REPORT': str(report),
        }), patch.object(entry, 'elevated', return_value=False), patch.object(entry.sys, 'frozen', True, create=True):
            self.assertEqual(entry.offline_smoke(), 2)
        self.assertFalse(report.exists())

    def test_spec_declares_windowed_no_elevation(self):
        text = (ROOT / 'packaging/windows/desktop.spec').read_text()
        compile(text, 'desktop.spec', 'exec')
        for flag in ('console=False', 'uac_admin=False', 'uac_uiaccess=False', 'upx=False'):
            self.assertIn(flag, text)
        tree = ast.parse(text)
        excluded = next(ast.literal_eval(n.value) for n in tree.body
                        if isinstance(n, ast.Assign) and any(
                            isinstance(t, ast.Name) and t.id == 'excluded' for t in n.targets))
        for name in ('windows_review', 'review_service', 'review_client', 'lab_control', 'service_admission'):
            self.assertIn('nyx_sentinel.' + name, excluded)
        self.assertNotIn('nyx_sentinel.enforcement', excluded)
        self.assertIn('enforcement', build.MODULES)
        for name in ('review_wire', 'winpipe', 'windows_status'):
            self.assertIn(name, build.MODULES)
            self.assertNotIn('nyx_sentinel.' + name, excluded)


    def test_status_build_exact_clean_commit_and_separate_receipt(self):
        commit = 'a' * 40
        # The builder canonicalizes the destination; Windows temp paths may use 8.3 aliases.
        dest = (self.root / 'status').resolve()
        def fake_build(command, **kwargs):
            self.assertIn('NyxSentinelStatus', command)
            self.assertIn('--onedir', command)
            self.assertTrue(kwargs['check'])
            bundle = dest / 'NyxSentinelStatus'
            bundle.mkdir()
            (bundle / 'NyxSentinelStatus.exe').write_bytes(b'fake fixture')
        with patch.object(build, 'require_native', return_value={'python': 'fixture'}), \
             patch.object(build.subprocess, 'check_output', side_effect=[commit, '', commit, '']), \
             patch.object(build.subprocess, 'run', side_effect=fake_build), \
             patch.object(build, 'verify_x64_pe') as pe:
            receipt = build.build_status(dest, commit)
            pe.assert_called_once_with(dest / 'NyxSentinelStatus/NyxSentinelStatus.exe')
        data = json.loads(receipt.read_text())
        self.assertEqual(data['mode'], 'STATUS_ONLY')
        self.assertEqual(data['source_commit'], commit)
        self.assertEqual(data['release'], 'BLOCKED')
        self.assertEqual(data['files'], build.inventory(dest / 'NyxSentinelStatus'))
        self.assertNotIn('status-service-build.json', data['files'])
        self.assertEqual(data['files']['LICENSE'], build.digest(ROOT / 'LICENSE'))
        self.assertEqual(data['notice_files'], {})
        self.assertEqual(data['notice_review'], 'NOT PROVIDED')
        admin = dest / 'status-admin'
        self.assertEqual(set(data['administrator_files']), {'status_provision.ps1', 'INSTALL.md', 'LICENSE'})
        self.assertEqual(data['administrator_files'], build.inventory(admin))
        self.assertEqual(data['administrator_files']['status_provision.ps1'],
                         build.digest(ROOT / 'packaging/windows/status_provision.ps1'))
        self.assertNotIn('status_provision.ps1', data['files'])
        self.assertNotIn('NyxSentinelStatus.exe', data['administrator_files'])

    def test_desktop_build_refuses_binary_notice_before_native_build(self):
        compiler = self.root / 'ISCC.exe'
        compiler.write_bytes(b'fixture')
        notices = self.root / 'notices'
        notices.mkdir()
        (notices / 'unexpected.exe').write_bytes(b'fixture')
        dest = self.root / 'desktop'
        with patch.object(build, 'require_native', return_value={}), \
             patch.object(build.subprocess, 'run') as native:
            with self.assertRaisesRegex(ValueError, 'plain text'):
                build.build(dest, compiler, notices)
            native.assert_not_called()
        self.assertFalse(dest.exists())

    def test_desktop_build_binds_notice_inventory_without_approval(self):
        compiler = self.root / 'ISCC.exe'
        compiler.write_bytes(b'fixture')
        notices = self.root / 'notices'
        notices.mkdir()
        (notices / 'LICENSE.txt').write_bytes(b'synthetic test notice')
        dest = self.root / 'desktop'

        def fake_build(command, **kwargs):
            if 'PyInstaller' in command:
                app = dest / 'bundle' / build.APP
                app.mkdir(parents=True)
                (app / (build.APP + '.exe')).write_bytes(b'fixture')
            else:
                folder = dest / 'installer'
                folder.mkdir()
                (folder / f'{build.APP}-{build.version(ROOT)}-Windows-x64-Setup.exe').write_bytes(b'fixture')

        with patch.object(build, 'require_native', return_value={}), \
             patch.object(build.subprocess, 'run', side_effect=fake_build), \
             patch.object(build, 'verify_x64_pe'):
            installer = build.build(dest, compiler, notices)
        manifest = json.loads((dest / 'build-manifest.json').read_text())
        self.assertTrue(installer.is_file())
        self.assertEqual(manifest['notice_files'], build.inventory(notices))
        self.assertEqual(manifest['notice_review'], 'NOT VERIFIED')
        self.assertEqual(manifest['release'], 'BLOCKED')
        self.assertEqual(manifest['bundle_files'], build.inventory(dest / 'bundle' / build.APP))

    def test_desktop_build_refuses_changed_frozen_payload_before_compiler(self):
        compiler = self.root / 'ISCC.exe'
        compiler.write_bytes(b'fixture')
        notices = self.root / 'notices'
        notices.mkdir()
        (notices / 'LICENSE.txt').write_bytes(b'synthetic test notice')
        dest = self.root / 'desktop'
        def fake_build(command, **kwargs):
            self.assertIn('PyInstaller', command)
            app = dest / 'bundle' / build.APP
            app.mkdir(parents=True)
            (app / (build.APP + '.exe')).write_bytes(b'fixture')
        original_copy = build.copy_status_notices
        def changed_copy(app, source, expected):
            original_copy(app, source, expected)
            (app / (build.APP + '.exe')).write_bytes(b'changed')
        with patch.object(build, 'require_native', return_value={}), \
             patch.object(build.subprocess, 'run', side_effect=fake_build) as native, \
             patch.object(build, 'verify_x64_pe'), \
             patch.object(build, 'copy_status_notices', side_effect=changed_copy):
            with self.assertRaisesRegex(ValueError, 'payload changed'):
                build.build(dest, compiler, notices)
            native.assert_called_once()
        self.assertFalse((dest / 'installer').exists())

    def test_status_notices_exact_text_inventory_and_mutation_refusal(self):
        notices = self.root / 'notices'
        notices.mkdir()
        (notices / 'Python-LICENSE.txt').write_bytes(b'synthetic license fixture')
        expected = build.inventory(notices)
        bundle = self.root / 'bundle'
        bundle.mkdir()
        self.assertEqual(build.copy_status_notices(bundle, notices, expected), expected)
        self.assertEqual(build.inventory(bundle / 'ThirdPartyNotices'), expected)
        (notices / 'Python-LICENSE.txt').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'changed before copy'):
            build.copy_status_notices(bundle, notices, expected)

    def test_status_notices_refuse_empty_binary_or_executable(self):
        notices = self.root / 'notices'
        notices.mkdir()
        bundle = self.root / 'bundle'
        bundle.mkdir()
        with self.assertRaisesRegex(ValueError, 'nonempty'):
            build.copy_status_notices(bundle, notices, {})
        item = notices / 'notice.exe'
        item.write_bytes(b'fixture')
        with self.assertRaisesRegex(ValueError, 'plain text'):
            build.copy_status_notices(bundle, notices, build.inventory(notices))
        item.unlink()
        (notices / 'notice.txt').write_bytes(b'binary\x00fixture')
        with self.assertRaisesRegex(ValueError, 'not plain text'):
            build.copy_status_notices(bundle, notices, build.inventory(notices))

    def test_status_build_refuses_unpinned_or_dirty_source_before_output(self):
        dest = self.root / 'status'
        with patch.object(build, 'require_native', return_value={}), \
             patch.object(build.subprocess, 'check_output', side_effect=['a' * 40, ' M file']), \
             patch.object(build.subprocess, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'exact source commit'):
                build.build_status(dest, 'main')
            with self.assertRaisesRegex(ValueError, 'exact clean source'):
                build.build_status(dest, 'a' * 40)
            run.assert_not_called()
        self.assertFalse(dest.exists())

    def test_production_status_service_is_separate_and_inventory_bound(self):
        workflow = (ROOT / '.github/workflows/windows-desktop-build.yml').read_text()
        script = (ROOT / 'tools/windows_status_hosted_smoke.ps1').read_text()
        entry_path = ROOT / 'packaging/windows/status_service_entry.py'
        self.assertIn('main(production=True)', entry_path.read_text())
        self.assertIn('--status-only --source-commit $env:GITHUB_SHA', workflow)
        self.assertIn('-ProductionIdentity -ExpectedInventory', workflow)
        self.assertIn('status-service-build.json', workflow)
        self.assertIn('-AdminBundle', workflow)
        self.assertIn('Exact packaged administrator tooling inventory PASS', script)
        self.assertIn('Join-Path $admin "status_provision.ps1"', script)
        self.assertIn('Confirm-BuildInventory $before', script)
        self.assertIn('Confirm-BuildInventory $staged', script)
        self.assertLess(script.index('Confirm-BuildInventory $staged'),
                        script.index('New-Service -Name $name'))
        self.assertIn("if ((Test-Path -LiteralPath $stage) -or (FixtureService))", script)
        self.assertIn("RUNNER_ENVIRONMENT -ne 'github-hosted'", script)
        self.assertNotIn('windows_status_service', build.MODULES)
        self.assertNotIn('status_service_entry.py', build.RECIPE)

    def test_explicit_production_provisioning_is_inactive_and_receipt_bound(self):
        script = (ROOT / 'packaging/windows/status_provision.ps1').read_text()
        smoke = (ROOT / 'tools/windows_status_hosted_smoke.ps1').read_text()
        self.assertIn('PROVISION INACTIVE STATUS ONLY', script)
        self.assertIn('Independent receipt hash mismatch', script)
        self.assertLess(script.index('Confirm-StatusInventory $inventory'), script.index('New-Item -ItemType Directory -Path $stage'))
        self.assertLess(script.index('Confirm-StatusInventory (Get-StatusInventory $stage)'), script.index('New-Service -Name $name'))
        self.assertIn('-StartupType Manual', script)
        self.assertNotIn('Start-Service', script)
        self.assertNotIn('sc.exe start', script)
        self.assertIn('Wrong receipt pin negative refused', smoke)
        self.assertIn('Provisioning opened status pipe unexpectedly', smoke)
        self.assertIn('status_provision.ps1', smoke)
        self.assertNotIn('status_provision.ps1', build.RECIPE)

    def test_production_entry_requires_pinned_administrator_package_before_mutation(self):
        script = (ROOT / 'packaging/windows/status_provision.ps1').read_text()
        smoke = (ROOT / 'tools/windows_status_hosted_smoke.ps1').read_text()
        self.assertIn('Administrator package hash mismatch', script)
        self.assertIn('Get-StatusInventory $adminRoot.FullName', script)
        self.assertLess(script.index('Administrator package hash mismatch'),
                        script.index('if ($RemoveStopped) {\n'))
        self.assertLess(script.index('Administrator package hash mismatch'),
                        script.index('New-Item -ItemType Directory -Path $stage'))
        self.assertIn('Altered administrator package refused before provisioning PASS', smoke)
        self.assertIn('WriteAllBytes($adminLicense,$licenseBytes)', smoke)

    def test_explicit_production_removal_requires_stopped_exact_identity(self):
        script = (ROOT / 'packaging/windows/status_provision.ps1').read_text()
        smoke = (ROOT / 'tools/windows_status_hosted_smoke.ps1').read_text()
        removal = script.split('if ($RemoveStopped) {\n', 1)[1].split('\ntry {', 1)[0]
        self.assertIn('REMOVE STOPPED STATUS ONLY', script)
        self.assertIn('Exact stopped status service required for removal', removal)
        self.assertIn('Exact approved plan required for removal', removal)
        self.assertLess(removal.index('Confirm-StatusInventory $installed'), removal.index('sc.exe delete'))
        self.assertLess(removal.index('Status service deletion unconfirmed'), removal.index('Remove-Item'))
        self.assertNotIn('sc.exe stop', removal)
        self.assertIn('Wrong removal identity negative refused', smoke)
        self.assertIn('Production removal unconfirmed', smoke)

    def test_orphan_recovery_is_separate_and_exact(self):
        script = (ROOT / 'packaging/windows/status_provision.ps1').read_text()
        smoke = (ROOT / 'tools/windows_status_hosted_smoke.ps1').read_text()
        orphan = script.split('if ($RemoveOrphaned) {\n', 1)[1].split('if ($RemoveStopped) {\n', 1)[0]
        self.assertIn('Conflicting status removal modes', script)
        self.assertIn('REMOVE ORPHANED STATUS PAYLOAD ONLY', script)
        self.assertIn('Orphan recovery requires absent service and process', orphan)
        self.assertIn('Exact approved plan required for orphan recovery', orphan)
        self.assertIn('Confirm-StatusInventory $installed $receipt.files', orphan)
        self.assertLess(orphan.rindex('Assert-OrphanedStatusAbsent'), orphan.index('Remove-Item -LiteralPath $stage'))
        for forbidden in ('sc.exe', 'New-Service', 'Start-Process', 'Stop-Process'):
            self.assertNotIn(forbidden, orphan)
        self.assertIn('Orphan recovery registered service negative failed', smoke)
        self.assertIn('Orphan recovery changed plan negative failed', smoke)
        self.assertIn('exact inactive orphan payload removed PASS', smoke)

    def test_provision_and_stopped_removal_refuse_live_status_process(self):
        script = (ROOT / 'packaging/windows/status_provision.ps1').read_text()
        smoke = (ROOT / 'tools/windows_status_hosted_smoke.ps1').read_text()
        removal = script.split('if ($RemoveStopped) {\n', 1)[1].split('\ntry {', 1)[0]
        self.assertIn("Name='NyxSentinelStatus.exe'", script)
        self.assertLess(removal.index('Assert-StatusProcessAbsent'), removal.index('sc.exe delete'))
        self.assertLess(removal.rindex('Assert-StatusProcessAbsent'), removal.index('Remove-Item'))
        self.assertIn('if (-not $RemoveStopped -and -not $RemoveOrphaned) { Assert-StatusProcessAbsent }', script)
        rollback = script.split('if ($created) {', 1)[1]
        self.assertLess(rollback.index('Provisioning rollback requires absent SCM identity'), rollback.index('Remove-Item'))
        self.assertLess(rollback.index('Assert-StatusProcessAbsent'), rollback.index('Remove-Item'))
        self.assertIn('RemoveStopped live image refused without mutation PASS', smoke)
        self.assertIn('Provision live image refused without mutation PASS', smoke)

    def test_post_registration_failure_requires_explicit_review_not_scm_deletion(self):
        script = (ROOT / 'packaging/windows/status_provision.ps1').read_text()
        smoke = (ROOT / 'tools/windows_status_hosted_smoke.ps1').read_text()
        rollback = script.rsplit('} catch {', 1)[1]
        registered = rollback.split('if ($created) {', 1)[0]
        self.assertIn('if ($registered)', registered)
        self.assertIn("throw 'Provisioning post-registration failure; service and payload retained for administrator inspection'", registered)
        self.assertNotIn('sc.exe delete', rollback)
        self.assertNotIn('Remove-Item', registered)
        self.assertIn('Post-registration identity read mismatch retained actual stopped service and payload PASS', smoke)
        self.assertIn('Explicit removal after injected read mismatch PASS', smoke)

    def test_removal_refuses_unexpected_empty_directories(self):
        script = (ROOT / 'packaging/windows/status_provision.ps1').read_text()
        smoke = (ROOT / 'tools/windows_status_hosted_smoke.ps1').read_text()
        self.assertIn("$RequireNonemptyDirectories -and $children.Count -eq 0", script)
        self.assertEqual(script.count('$installed = Get-StatusInventory $stage -RequireNonemptyDirectories'), 2)
        for mode in ('RemoveStopped', 'RemoveOrphaned'):
            self.assertIn(f'{mode} extra directory refused without mutation PASS', smoke)

    def test_status_configuration_requires_explicit_digest_and_local_identity(self):
        from nyx_sentinel import windows_status
        from unittest.mock import Mock
        sid = 'S-1-5-21-1-2-3-4'
        api = Mock()
        api.process_sid.return_value = sid
        with patch.object(windows_status.winpipe, '_Api', return_value=api) as native, \
             patch.object(windows_status.winpipe, 'connect') as connect:
            with self.assertRaises(ValueError):
                windows_status.current_account_endpoint('invalid')
            native.assert_not_called()
            self.assertEqual(windows_status.current_account_endpoint('a' * 64),
                             windows_status.WindowsStatusEndpoint(sid, 'a' * 64))
            connect.assert_not_called()
            api.process_sid.side_effect = OSError('private native error')
            with self.assertRaises(OSError):
                windows_status.current_account_endpoint('b' * 64)
            connect.assert_not_called()

    def test_isolated_staged_country_import_and_planner(self):
        stage = build.stage(ROOT, self.root / 'stage')
        # Import only the staged source, not a checkout or ambient installation.
        # This is an offline pure-Python import/compile check, not a GUI launch.
        script = '''
import json, sys, tempfile
from pathlib import Path
stage = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(stage))
from nyx_sentinel import country, enforcement
for mod in (country, enforcement):
    assert Path(mod.__file__).resolve().is_relative_to(stage)
with tempfile.TemporaryDirectory() as work:
    store = country.CountryStore(work)
    store.put("US", json.dumps({"countryCode":"US", "prefixes":{
        "ipv4":["8.8.8.0/24"], "ipv6":[]}}).encode())
    store.set_staged(["US"])
    plan = store.compile_staged(essential=("8.8.8.8/32",),
        directions=("out",), lease_seconds=30).plan
    assert enforcement.validate_plan(plan) == plan
    assert "8.8.8.8/32" not in plan.ipv4
assert "nyx_sentinel.review_service" not in sys.modules
'''
        result = subprocess.run([sys.executable, '-I', '-B', '-c', script, str(stage)],
                                cwd=self.root, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)


class DesktopAdmissionTests(unittest.TestCase):
    def test_smoke_checks_real_overview_widgets_not_legacy_shell(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        root = Mock()
        main = Mock()
        graph = Mock()
        root.winfo_children.return_value = [main]
        main.winfo_children.return_value = [graph]
        main.winfo_exists.return_value = 1
        graph.winfo_exists.return_value = 1
        dashboard = SimpleNamespace(shell=None, main=main, graph=graph)
        entry.verify_dashboard_widgets(root, dashboard)
        for widget, method, absent in ((root, 'winfo_children', []),
                                       (main, 'winfo_exists', 0),
                                       (main, 'winfo_children', []),
                                       (graph, 'winfo_exists', 0)):
            with self.subTest(method=method):
                check = getattr(widget, method)
                previous = check.return_value
                check.return_value = absent
                try:
                    with self.assertRaisesRegex(RuntimeError, 'widget construction failed'):
                        entry.verify_dashboard_widgets(root, dashboard)
                finally:
                    check.return_value = previous
        dashboard.graph = None
        with self.assertRaisesRegex(RuntimeError, 'widget construction failed'):
            entry.verify_dashboard_widgets(root, dashboard)

    def test_smoke_refuses_non_hosted_before_elevation(self):
        with patch.dict(entry.os.environ, {'RUNNER_ENVIRONMENT': 'self-hosted'}), patch.object(entry, 'elevated') as check:
            self.assertEqual(entry.offline_smoke(), 2)
            check.assert_not_called()

    def test_wrong_platform(self):
        with patch.object(entry.sys, 'platform', 'linux'), patch.object(entry.sys, 'argv', ['app']), patch.object(entry, 'error'), patch.object(entry, 'elevated') as check:
            self.assertEqual(entry.main(), 2)
            check.assert_not_called()

    def test_arguments_refused(self):
        with patch.object(entry.sys, 'platform', 'win32'), patch.object(entry.sys, 'argv', ['app', 'review-client']), patch.object(entry, 'error'), patch.object(entry, 'elevated') as check:
            self.assertEqual(entry.main(), 2)
            check.assert_not_called()

    def test_elevated_and_unknown_rejected(self):
        with patch.object(entry.sys, 'platform', 'win32'), patch.object(entry.sys, 'argv', ['app']), patch.object(entry, 'error') as error:
            with patch.object(entry, 'elevated', return_value=True):
                self.assertEqual(entry.main(), 2)
            with patch.object(entry, 'elevated', side_effect=OSError('token unavailable')):
                self.assertEqual(entry.main(), 2)
            self.assertEqual(error.call_count, 2)

    def test_standard_token_launches_without_endpoint(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        launch = Mock()
        with patch.dict(sys.modules, {'nyx_sentinel.gui': SimpleNamespace(launch=launch)}), patch.object(entry.sys, 'platform', 'win32'), patch.object(entry.sys, 'argv', ['app']), patch.object(entry, 'elevated', return_value=False):
            self.assertEqual(entry.main(), 0)
            launch.assert_called_once_with()

    def test_gui_failure_not_success(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        launch = Mock(side_effect=RuntimeError('private path'))
        with patch.dict(sys.modules, {'nyx_sentinel.gui': SimpleNamespace(launch=launch)}), patch.object(entry.sys, 'platform', 'win32'), patch.object(entry.sys, 'argv', ['app']), patch.object(entry, 'elevated', return_value=False), patch.object(entry, 'error') as error:
            self.assertEqual(entry.main(), 2)
            self.assertNotIn('private path', error.call_args.args[0])


if __name__ == '__main__':
    unittest.main()
