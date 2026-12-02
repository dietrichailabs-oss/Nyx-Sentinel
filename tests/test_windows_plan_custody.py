import unittest
from unittest.mock import patch
from nyx_sentinel import windows_plan_custody as custody, winpipe
from nyx_sentinel.review_wire import AdmissionError


class WindowsPlanCustodyTests(unittest.TestCase):
    def test_exact_acl(self):
        for directory in (False, True):
            flags = 3 if directory else 0
            aces = [(0, flags, custody.FULL, custody.ADMIN),
                    (0, flags, custody.FULL, winpipe.SYSTEM_SID)]
            custody.verify_custody(custody.ADMIN, True, aces, directory=directory)
            for owner, protected, entries in (
                    ('S-1-5-21-1-2-3-4', True, aces),
                    (custody.ADMIN, False, aces),
                    (custody.ADMIN, True, aces + [(0, flags, 1, 'S-1-1-0')]),
                    (custody.ADMIN, True, [aces[0], aces[0]]),
                    (custody.ADMIN, True, [aces[0], (0, flags | 16, custody.FULL, winpipe.SYSTEM_SID)])):
                with self.assertRaises(AdmissionError):
                    custody.verify_custody(owner, protected, entries, directory=directory)

    def test_refuse_reparse_hardlinks_and_wrong_type(self):
        custody.verify_object(0x10, 1, directory=True)
        custody.verify_object(0x20, 1, directory=False)
        for attrs, links, directory in ((0x410, 1, True), (0x420, 1, False),
                                        (0x20, 2, False), (0x10, 1, False),
                                        (0x20, 1, True)):
            with self.assertRaises(AdmissionError):
                custody.verify_object(attrs, links, directory=directory)

    def test_bad_digest_never_opens_native_api(self):
        with patch.object(custody, '_FileApi') as api:
            with self.assertRaises(AdmissionError):
                custody.load_protected_plan('unused', 'bad')
            api.assert_not_called()

    def test_non_system_never_opens_file(self):
        with patch.object(custody, '_FileApi') as api:
            api.return_value.process_sid.return_value = 'S-1-5-21-1-2-3-4'
            with self.assertRaises(AdmissionError):
                custody.load_protected_plan('unused', 'a'*64)
            api.return_value.open_object.assert_not_called()
