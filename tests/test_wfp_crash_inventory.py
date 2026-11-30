import hashlib
from pathlib import Path
import tempfile
import unittest
from native.windows.inspect_crash import Keys, extract_keys, classify, verified_bytes, MAX_TRANSCRIPT

LAYER = 'a0000000-0000-4000-8000-000000000000'
F1 = 'b0000000-0000-4000-8000-000000000001'
F2 = 'b0000000-0000-4000-8000-000000000002'
KEYS = Keys(LAYER, (F1, F2))
PREFIX = f'WFP_V2_SUBLAYER {LAYER}\nWFP_V2_FILTER_KEY {F1}\nWFP_V2_FILTER_KEY {F2}\n'.encode()
REPORT = f'WFP_INV_V1_SUBLAYER {LAYER} ABSENT\nWFP_INV_V1_FILTER {F1} ABSENT\nWFP_INV_V1_FILTER {F2} ABSENT\nWFP_INV_V1_COMPLETE 2\n'


class CrashInventoryTests(unittest.TestCase):
    def test_exact_prefix(self):
        self.assertEqual(extract_keys(PREFIX, 2), KEYS)

    def test_crlf(self):
        self.assertEqual(extract_keys(PREFIX.replace(b'\n', b'\r\n'), 2), KEYS)

    def test_abrupt_post_prefix(self):
        self.assertEqual(extract_keys(PREFIX + b'WFP_V2_FILTER_READBA', 2), KEYS)

    def test_incomplete_prefix(self):
        for raw in (PREFIX[:-1], PREFIX[:-10], PREFIX.splitlines()[0]):
            with self.subTest(raw=raw), self.assertRaises(ValueError): extract_keys(raw, 2)

    def test_prefix_extra(self):
        with self.assertRaises(ValueError): extract_keys(PREFIX + f'WFP_V2_FILTER_KEY {LAYER}\n'.encode(), 2)

    def test_wrong_order(self):
        with self.assertRaises(ValueError): extract_keys(b'\n'.join(reversed(PREFIX.splitlines())) + b'\n', 2)

    def test_duplicate(self):
        with self.assertRaises(ValueError): extract_keys(PREFIX.replace(F2.encode(), F1.encode()), 2)

    def test_layer_as_filter(self):
        with self.assertRaises(ValueError): extract_keys(PREFIX.replace(F2.encode(), LAYER.encode()), 2)

    def test_nil(self):
        with self.assertRaises(ValueError): extract_keys(PREFIX.replace(F2.encode(), b'00000000-0000-0000-0000-000000000000'), 2)

    def test_noncanonical(self):
        for bad in (F1.upper().encode(), F1.encode() + b' ', F1.encode() + b'\x00'):
            with self.subTest(bad=bad), self.assertRaises(ValueError): extract_keys(PREFIX.replace(F1.encode(), bad), 2)

    def test_count_bounds(self):
        for count in (True, 0, 1, 3, 4097):
            with self.subTest(count=count), self.assertRaises(ValueError): extract_keys(PREFIX, count)

    def test_size_bound(self):
        with self.assertRaises(ValueError): extract_keys(PREFIX + b'x' * MAX_TRANSCRIPT, 2)

    def test_payload(self):
        self.assertEqual(KEYS.payload(), f'NYX_WFP_INVENTORY_V1\n2\n{LAYER}\n{F1}\n{F2}\n')

    def test_absent(self):
        self.assertEqual(classify(KEYS, 0, REPORT, ''), 'KNOWN_KEYS_ABSENT')

    def test_present(self):
        for i in range(3):
            lines = REPORT.splitlines(); lines[i] = lines[i].replace('ABSENT', 'PRESENT')
            self.assertEqual(classify(KEYS, 3, '\n'.join(lines) + '\n', ''), 'KNOWN_KEYS_PRESENT')

    def test_status_contradiction(self):
        self.assertEqual(classify(KEYS, 3, REPORT, ''), 'STOP_UNCONFIRMED')
        self.assertEqual(classify(KEYS, 0, REPORT.replace('ABSENT', 'PRESENT'), ''), 'STOP_UNCONFIRMED')

    def test_missing_or_added_record(self):
        lines = REPORT.splitlines()
        for i in range(len(lines)):
            self.assertEqual(classify(KEYS, 0, '\n'.join(lines[:i] + lines[i+1:]) + '\n', ''), 'STOP_UNCONFIRMED')
        self.assertEqual(classify(KEYS, 0, REPORT + 'extra\n', ''), 'STOP_UNCONFIRMED')

    def test_foreign_key_or_wrong_kind(self):
        for altered in (REPORT.replace(F2, F1), REPORT.replace('FILTER', 'SUBLAYER'), REPORT.replace('COMPLETE 2', 'COMPLETE 3')):
            self.assertEqual(classify(KEYS, 0, altered, ''), 'STOP_UNCONFIRMED')

    def test_errors_override(self):
        for rc, err in ((2, ''), (0, 'access denied'), (False, ''), (3, 'warning')):
            self.assertEqual(classify(KEYS, rc, REPORT, err), 'STOP_UNCONFIRMED')

    def test_partial_report(self):
        self.assertEqual(classify(KEYS, 0, REPORT[:-1], ''), 'STOP_UNCONFIRMED')

    def test_verified_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'raw.log'; path.write_bytes(PREFIX)
            digest = hashlib.sha256(PREFIX).hexdigest()
            self.assertEqual(verified_bytes(path, digest, MAX_TRANSCRIPT), PREFIX)
            for expected, limit in ((digest.upper(), MAX_TRANSCRIPT), ('0' * 64, MAX_TRANSCRIPT), (digest, 2)):
                with self.assertRaises(ValueError): verified_bytes(path, expected, limit)

    def test_capture_preserves_bytes_and_normalizes_for_classifier(self):
        import io
        from native.windows.run_lab import read_capture
        raw = PREFIX.replace(b'\n', b'\r\n')
        stream = io.BytesIO(raw)
        self.assertEqual(read_capture(stream), PREFIX.decode())
        self.assertEqual(stream.getvalue(), raw)

    def test_capture_bound_and_non_ascii(self):
        import io
        from native.windows.run_lab import read_capture
        for raw in (b'x' * (MAX_TRANSCRIPT + 1), b'\xff'):
            with self.subTest(size=len(raw)), self.assertRaises((ValueError, RuntimeError)):
                read_capture(io.BytesIO(raw))
