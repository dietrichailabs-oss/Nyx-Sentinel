import json
import unittest
from native.linux.table_inventory import (InventoryError, TableIdentity, parse_table_inventory,
                                          find_trial, verify_absent, MAX_BYTES)

NAME = 'nyx_sentinel_' + 'b'*16
META = {'metainfo': {'json_schema_version': 1}}


def table(family='inet', name=NAME, handle=1):
    return {'table': {'family': family, 'name': name, 'handle': handle}}


def encode(*entries):
    return json.dumps({'nftables': [META, *entries]})


class InventoryTests(unittest.TestCase):
    def test_empty_with_schema(self):
        self.assertEqual(parse_table_inventory(encode()), ())

    def test_exact_family_name_handle(self):
        tables = parse_table_inventory(encode(table('ip', NAME, 1), table('inet', NAME, 2)))
        self.assertEqual(find_trial(tables, NAME), TableIdentity('inet', NAME, 2))

    def test_foreign_only_is_not_trial(self):
        self.assertIsNone(find_trial(parse_table_inventory(encode(table('ip'))), NAME))

    def test_duplicate_json_keys_fail(self):
        with self.assertRaises(InventoryError):
            parse_table_inventory('{"nftables": [], "nftables": []}')
        with self.assertRaises(InventoryError):
            parse_table_inventory('{"nftables":[{"metainfo":{"json_schema_version":1}},'
                                  '{"table":{"family":"inet","name":"x","handle":1,"handle":2}}]}')

    def test_bad_schema_or_envelope(self):
        for val in ({}, {'nftables': []}, {'nftables': [table()]}, {'nftables': [META], 'extra': 1},
                    *[{'nftables': [{'metainfo': {'json_schema_version': s}}]} for s in (True, 0, 2, '1')]):
            with self.subTest(val=val), self.assertRaises(InventoryError):
                parse_table_inventory(json.dumps(val))

    def test_invalid_handle(self):
        for h in (0, -1, True, 2**64, None, '1', 1.2):
            with self.subTest(h=h), self.assertRaises(InventoryError):
                parse_table_inventory(encode(table(handle=h)))

    def test_invalid_family(self):
        for f in ('', 'unknown', None, 4):
            with self.subTest(f=f), self.assertRaises(InventoryError):
                parse_table_inventory(encode(table(family=f)))

    def test_invalid_name(self):
        for n in ('', '\n', 'a'*256, None, 5):
            with self.subTest(n=n), self.assertRaises(InventoryError):
                parse_table_inventory(encode(table(name=n)))

    def test_duplicate_name_or_handle(self):
        for other in (table(handle=2), table(name='other')):
            with self.subTest(other=other), self.assertRaises(InventoryError):
                parse_table_inventory(encode(table(), other))

    def test_unknown_object_or_extra_entry(self):
        for e in (None, {}, META, {'chain': {}}, {'table': None}, {**table(), 'extra': 1}):
            with self.subTest(e=e), self.assertRaises(InventoryError):
                parse_table_inventory(encode(e))

    def test_size_and_nonstandard_json(self):
        for val in (' '* (MAX_BYTES+1), 'NaN', '{"nftables":Infinity}', b'{}'):
            with self.subTest(kind=type(val)), self.assertRaises(InventoryError):
                parse_table_inventory(val)

    def test_renamed_handle_and_reused_name_not_absent(self):
        own = TableIdentity('inet', NAME, 1)
        self.assertFalse(verify_absent(parse_table_inventory(encode(table(name='other'))), own))
        self.assertFalse(verify_absent(parse_table_inventory(encode(table(handle=2))), own))
        self.assertTrue(verify_absent(parse_table_inventory(encode(table('ip'))), own))

    def test_invalid_trial_name(self):
        for n in ('x', NAME+'; flush ruleset', None):
            with self.subTest(n=n), self.assertRaises(InventoryError):
                find_trial((), n)
