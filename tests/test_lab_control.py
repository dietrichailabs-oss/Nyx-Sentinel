from dataclasses import asdict, replace
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from nyx_sentinel.enforcement import build_plan
from nyx_sentinel.lab_control import (encode_plan, decode_plan, load_approved_plan,
    approved_wfp_payload, classify_wfp, LabState, wfp_probe_filter_count)
from nyx_sentinel.ranges import parse_list, ListError


class LabControlTests(unittest.TestCase):
    def setUp(self):
        self.plan = build_plan(parse_list(b'11.0.0.5\n2606:4700::123'), essential=['11.0.0.1'])
        self.raw = encode_plan(self.plan)

    def test_roundtrip(self):
        self.assertEqual(decode_plan(self.raw), self.plan)

    def test_exact_approved_digest(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'plan.json'
            path.write_bytes(self.raw)
            self.assertEqual(load_approved_plan(path, self.plan.digest), self.plan)
            for bad in ('0' * 64, self.plan.digest.upper(), 'abc', ''):
                with self.subTest(bad=bad), self.assertRaises(ListError):
                    load_approved_plan(path, bad)
            path.write_bytes(encode_plan(replace(self.plan, lease_seconds=61)))
            with self.assertRaises(ListError):
                load_approved_plan(path, self.plan.digest)

    def test_duplicate_keys(self):
        raw = self.raw.replace(b'"lease_seconds": 60', b'"lease_seconds": 5, "lease_seconds": 60')
        with self.assertRaises(ListError): decode_plan(raw)

    def test_malformed_types(self):
        for key, value in [('ipv4', '11.0.0.5/32'), ('ipv6', [12]), ('essential', [[]]),
                           ('protected', {'x': 1}), ('directions', ['in', 'in']),
                           ('lease_seconds', True), ('lease_seconds', float('nan'))]:
            with self.subTest(key=key), self.assertRaises(ListError):
                decode_plan(json.dumps({**asdict(self.plan), key: value}).encode())

    def test_missing_and_extra_fields(self):
        data = asdict(self.plan)
        data.pop('essential')
        for candidate in (data, {**asdict(self.plan), 'command': 'anything'}, []):
            with self.assertRaises(ListError): decode_plan(json.dumps(candidate).encode())

    def test_size_cap(self):
        with patch('nyx_sentinel.lab_control.MAX_PLAN_BYTES', 5), self.assertRaises(ListError):
            decode_plan(self.raw)

    def test_forged_protection(self):
        for changes in ({'ipv4': ['11.0.0.1/32']}, {'ipv4': ['127.0.0.1/32']}, {'protected': []}):
            with self.assertRaises(ListError):
                decode_plan(json.dumps({**asdict(self.plan), **changes}).encode())

    def test_payload_requires_approval(self):
        with self.assertRaises(ListError): approved_wfp_payload(self.plan, '0' * 64)
        self.assertIn('NYX_SENTINEL_LAB_V2', approved_wfp_payload(self.plan, self.plan.digest))

    def test_group_probe_count_preserves_family_direction_and_ceiling(self):
        plan = build_plan(parse_list(b'11.0.0.5\n11.0.0.7\n2606:4700::123\n2606:4700::125'),
                          essential=['11.0.0.1'])
        self.assertEqual(wfp_probe_filter_count(plan, 1), 8)
        self.assertEqual(wfp_probe_filter_count(plan, 32), 4)
        for invalid in (True, 0, 64):
            with self.assertRaises(ListError):
                wfp_probe_filter_count(plan, invalid)
        with patch('nyx_sentinel.enforcement.MAX_WINDOWS_FILTERS', 3), self.assertRaises(ListError):
            wfp_probe_filter_count(plan, 32)

    def test_group_probe_evidence_never_normal_acceptance(self):
        self.assert_stop(self.transcript() + ['WFP_GROUP_PROBE native_packet_equivalence=NOT_ESTABLISHED'])

    def transcript(self):
        count = self.plan.prefix_count * len(self.plan.directions)
        layer = '10000000-0000-4000-8000-000000000000'
        keys = [f'20000000-0000-4000-8000-{i:012x}' for i in range(count)]
        return ([f'WFP_V2_SUBLAYER {layer}'] + [f'WFP_V2_FILTER_KEY {key}' for key in keys] +
                [f'WFP_V2_FILTER_READBACK {key} {i+1}' for i, key in enumerate(keys)] +
                [f'WFP_V2_COMMITTED {count} lease=60s', f'WFP_V2_ABSENT {layer} {count}'])

    def classify(self, lines, status=0, stderr=''):
        return classify_wfp(self.plan, status, '\n'.join(lines) + '\n', stderr)

    def assert_stop(self, lines, status=0, stderr=''):
        report = self.classify(lines, status, stderr)
        self.assertEqual(report.state, LabState.STOP_UNCONFIRMED)
        self.assertFalse(report.traffic_verified)

    def test_helper_acknowledgment_never_traffic_proof(self):
        report = self.classify(self.transcript())
        self.assertEqual(report.state, LabState.CLEANUP_REPORTED)
        self.assertFalse(report.traffic_verified)
        self.assertEqual(report.plan_digest, self.plan.digest)

    def test_old_helper_protocol_refused(self):
        self.assert_stop(['TRIAL_FILTERS_COMMITTED 4 lease=60s; traffic proof still required',
                          'DYNAMIC_SESSION_CLOSED; verify actual connectivity separately'])

    def test_nonzero_exit(self):
        self.assert_stop(self.transcript(), status=2)

    def test_error_output_overrides_success(self):
        self.assert_stop(self.transcript(), stderr='native error')

    def test_every_missing_record(self):
        lines = self.transcript()
        for i in range(len(lines)):
            with self.subTest(i=i): self.assert_stop(lines[:i] + lines[i+1:])

    def test_extra_record(self):
        self.assert_stop(self.transcript() + ['extra'])

    def test_duplicate_planned_key(self):
        lines = self.transcript(); lines[2] = lines[1]
        self.assert_stop(lines)

    def test_layer_key_reused_as_filter(self):
        lines = self.transcript(); lines[1] = lines[0].replace('SUBLAYER', 'FILTER_KEY')
        self.assert_stop(lines)

    def test_nil_key(self):
        lines = self.transcript(); lines[0] = 'WFP_V2_SUBLAYER 00000000-0000-0000-0000-000000000000'
        self.assert_stop(lines)

    def test_malformed_key(self):
        lines = self.transcript(); lines[1] = lines[1].replace('20000000-', 'Z0000000-')
        self.assert_stop(lines)

    def test_readback_must_match_ordered_keys(self):
        lines = self.transcript(); count = self.plan.prefix_count * len(self.plan.directions)
        lines[count+1], lines[count+2] = lines[count+2], lines[count+1]
        self.assert_stop(lines)

    def test_duplicate_filter_id(self):
        lines = self.transcript(); count = self.plan.prefix_count * len(self.plan.directions)
        lines[count+2] = lines[count+2].rsplit(' ', 1)[0] + ' 1'
        self.assert_stop(lines)

    def test_invalid_filter_id(self):
        count = self.plan.prefix_count * len(self.plan.directions)
        for bad in ('0', '-1', '01', str(2**64), '1'*100, '١'):
            with self.subTest(bad=bad):
                lines = self.transcript(); lines[count+1] = lines[count+1].rsplit(' ', 1)[0] + ' ' + bad
                self.assert_stop(lines)

    def test_maximum_unsigned_id(self):
        lines = self.transcript(); count = self.plan.prefix_count * len(self.plan.directions)
        lines[count+1] = lines[count+1].rsplit(' ', 1)[0] + ' ' + str(2**64-1)
        self.assertEqual(self.classify(lines).state, LabState.CLEANUP_REPORTED)

    def test_commit_count_and_lease(self):
        for text in ('WFP_V2_COMMITTED 0 lease=60s', 'WFP_V2_COMMITTED 4 lease=61s'):
            lines = self.transcript(); lines[-2] = text; self.assert_stop(lines)

    def test_absence_key_and_count(self):
        lines = self.transcript(); lines[-1] = lines[-1].rsplit(' ', 1)[0] + ' 0'
        self.assert_stop(lines)
        lines = self.transcript(); lines[-1] = lines[-1].replace('10000000-', '30000000-')
        self.assert_stop(lines)

    def test_terminal_order(self):
        lines = self.transcript(); lines[-2], lines[-1] = lines[-1], lines[-2]
        self.assert_stop(lines)

    def test_no_ambiguous_whitespace(self):
        lines = self.transcript(); lines[0] += ' '; self.assert_stop(lines)
        lines = self.transcript(); lines[1] += '\r'; self.assert_stop(lines)

    def test_bounded_transcript(self):
        self.assert_stop(['x' * (1024*1024+1)])

if __name__ == '__main__': unittest.main()
