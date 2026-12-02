import unittest
from pathlib import PureWindowsPath
from unittest.mock import patch

from nyx_sentinel import windows_status_service as service, windows_scm as scm
from nyx_sentinel.review_wire import AdmissionError

SID = 'S-1-5-21-123-456-789-1001'
DIGEST = 'a' * 64
NAME = 'NyxSentinelStatusFixture_' + 'b' * 32


class ServiceEntryTests(unittest.TestCase):
    def test_explicit_service_identity(self):
        for production, name, root, exe in (
                (True, 'NyxSentinelStatus', 'NyxSentinel', 'NyxSentinelStatus.exe'),
                (False, NAME, NAME, 'NyxSentinelStatusFixture.exe')):
            path = PureWindowsPath('C:/Program Files') / root / exe
            self.assertEqual(service.validate_entry(name, path, SID, DIGEST,
                                                   production=production), SID)
            for wrong_name, wrong_path, wrong_mode in (
                    (name, path, not production), ('Spooler', path, production),
                    (name, path.with_name('other.exe'), production),
                    (name, path.parent.parent / 'other' / exe, production)):
                with self.assertRaises(ValueError):
                    service.validate_entry(wrong_name, wrong_path, SID, DIGEST,
                                           production=wrong_mode)

    def test_production_name_requires_explicit_mode(self):
        self.assertFalse(scm.valid_service_name('NyxSentinelStatus'))
        self.assertTrue(scm.valid_service_name('NyxSentinelStatus', production=True))
        self.assertFalse(scm.valid_service_name(NAME, production=True))
        self.assertFalse(scm.valid_service_name(NAME, production=1))

    def test_frozen_provisioning_preflight_never_enters_scm(self):
        with patch.object(service.sys, 'platform', 'win32'), \
                patch.object(service.sys, 'frozen', True, create=True), \
                patch.object(service.sys, 'argv', ['exe', '--check-plan',
                             'NyxSentinelStatus', SID, DIGEST]), \
                patch.object(service, 'Path', return_value=PureWindowsPath(
                    'C:/Program Files/NyxSentinel/NyxSentinelStatus.exe')), \
                patch.object(service.windows_plan_custody, 'check_provisioned_plan') as check, \
                patch.object(scm, 'run_status_service') as run:
            self.assertEqual(service.main(production=True), 0)
            check.assert_called_once_with(PureWindowsPath('C:/Program Files/NyxSentinel'), DIGEST)
            self.assertEqual(service.main(production=False), 2)
            check.side_effect = AdmissionError('refused')
            self.assertEqual(service.main(production=True), 16)
            run.assert_not_called()

    def test_bad_plan_cannot_prepare_worker(self):
        with patch.object(service.windows_plan_custody, 'load_protected_plan',
                          side_effect=AdmissionError('refused')), patch.object(service, 'run_worker') as run:
            with self.assertRaises(AdmissionError):
                service.prepare_worker('root', SID, DIGEST)
            run.assert_not_called()

    def test_prepare_pins_plan_before_worker(self):
        plan = object()
        stop = object()
        with patch.object(service.windows_plan_custody, 'load_protected_plan',
                          return_value=plan) as load, patch.object(service, 'run_worker', return_value=0) as run:
            worker = service.prepare_worker('root', SID, DIGEST)
            load.assert_called_once_with('root', DIGEST)
            run.assert_not_called()
            self.assertEqual(worker(stop), 0)
            run.assert_called_once_with(plan, SID, stop)


if __name__ == '__main__':
    unittest.main()
