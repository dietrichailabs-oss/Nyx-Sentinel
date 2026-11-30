from dataclasses import replace
import json
from subprocess import CompletedProcess
import unittest
from native.linux.drop_counters import parse_chain, read_snapshot, counter_delta, MAX_BYTES
from native.linux.table_inventory import InventoryError, TableIdentity

T = TableIdentity('inet', 'nyx_sentinel_' + 'a'*16, 1)
META = {'metainfo': {'json_schema_version': 1}}


def fixture(direction='out', families=(4, 6), packets=0, octets=0):
    chain, field = ('output', 'daddr') if direction == 'out' else ('input', 'saddr')
    return {'nftables': [META, {'chain': {'family': 'inet', 'table': T.name, 'name': chain,
        'handle': 1, 'type': 'filter', 'hook': chain, 'prio': 10, 'policy': 'accept'}},
        *[{'rule': {'family': 'inet', 'table': T.name, 'chain': chain, 'handle': 2+i,
            'expr': [{'match': {'op': '==', 'left': {'payload': {'protocol': 'ip' if f == 4 else 'ip6', 'field': field}},
                                'right': f'@blocked{f}'}}, {'counter': {'packets': packets, 'bytes': octets}}, {'drop': None}]}}
          for i, f in enumerate(families)]]}


def parse(obj, direction='out', families=(4, 6)):
    return parse_chain(json.dumps(obj), T, direction, families)


def inventory(identity=T):
    return json.dumps({'nftables': [META, {'table': {'family': identity.family, 'name': identity.name, 'handle': identity.handle}}]})


class CounterTests(unittest.TestCase):
    def test_dual_family(self):
        rows = parse(fixture(packets=7, octets=420))
        self.assertEqual([(r.family, r.packets, r.bytes) for r in rows], [(4, 7, 420), (6, 7, 420)])

    def test_inbound_single_family(self):
        for family in (4, 6):
            self.assertEqual(parse(fixture('in', (family,)), 'in', (family,))[0].chain, 'input')

    def test_malformed_or_oversize(self):
        for raw in ('{}', '[]', '{', ' '* (MAX_BYTES+1), '{"nftables":[],"nftables":[]}'):
            with self.subTest(raw=raw[:30]), self.assertRaises(InventoryError):
                parse_chain(raw, T, 'out', (4, 6))

    def test_wrong_schema(self):
        for version in (True, 2, '1'):
            obj = fixture(); obj['nftables'][0] = {'metainfo': {'json_schema_version': version}}
            with self.assertRaises(InventoryError): parse(obj)

    def test_foreign_table(self):
        obj = fixture(); obj['nftables'][1]['chain']['table'] = 'foreign'
        with self.assertRaises(InventoryError): parse(obj)

    def test_chain_semantics(self):
        for k, v in [('hook', 'input'), ('policy', 'drop'), ('prio', 0), ('type', 'nat')]:
            obj = fixture(); obj['nftables'][1]['chain'][k] = v
            with self.assertRaises(InventoryError): parse(obj)

    def test_rule_identity(self):
        for k, v in [('table', 'foreign'), ('family', 'ip'), ('chain', 'input'), ('handle', True)]:
            obj = fixture(); obj['nftables'][2]['rule'][k] = v
            with self.assertRaises(InventoryError): parse(obj)

    def test_rule_count_order(self):
        for change in ('missing', 'extra', 'reversed'):
            obj = fixture(); rows = obj['nftables']
            if change == 'missing': rows.pop()
            elif change == 'extra': rows.append(rows[-1])
            else: rows[-2:] = rows[-2:][::-1]
            with self.assertRaises(InventoryError): parse(obj)

    def test_duplicate_handles(self):
        obj = fixture(); obj['nftables'][3]['rule']['handle'] = 2
        with self.assertRaises(InventoryError): parse(obj)

    def test_wrong_verdict_or_match(self):
        for index, value in [(2, {'accept': None}), (0, {'match': {'op': '!=', 'left': {'payload': {'protocol': 'ip', 'field': 'daddr'}}, 'right': '@blocked4'}}), (0, {'match': {'op': '==', 'left': {'payload': {'protocol': 'ip', 'field': 'saddr'}}, 'right': '@blocked4'}})]:
            obj = fixture(); obj['nftables'][2]['rule']['expr'][index] = value
            with self.assertRaises(InventoryError): parse(obj)

    def test_bad_counter_values(self):
        for value in (-1, True, 2**64, '5', 1.0, None):
            obj = fixture(); obj['nftables'][2]['rule']['expr'][1]['counter']['packets'] = value
            with self.assertRaises(InventoryError): parse(obj)

    def test_delta_and_zero(self):
        a, b = parse(fixture(packets=2, octets=100)), parse(fixture(packets=4, octets=220))
        self.assertEqual(counter_delta(a, b), ((4, 2, 120), (6, 2, 120)))
        self.assertEqual(counter_delta(a, a), ((4, 0, 0), (6, 0, 0)))

    def test_delta_rejects_reset_or_inconsistent(self):
        a = parse(fixture(packets=2, octets=100))
        for p, b in [(1, 200), (3, 99), (2, 101), (3, 100)]:
            with self.assertRaises(InventoryError): counter_delta(a, parse(fixture(packets=p, octets=b)))

    def test_delta_rejects_replaced_objects(self):
        a = parse(fixture())
        for change in ({'rule_handle': 99}, {'chain_handle': 99}, {'table': replace(T, handle=99)}, {'family': 6}):
            with self.assertRaises(InventoryError): counter_delta(a, (replace(a[0], **change), a[1]))
        with self.assertRaises(InventoryError): counter_delta(a, a[:1])

    def test_readonly_commands_and_bracketing(self):
        calls = []
        def read(args):
            calls.append(args)
            return CompletedProcess(args, 0, inventory() if args[-1] == 'tables' else json.dumps(fixture()), '')
        self.assertEqual(read_snapshot(read, T, 'out', (4, 6)), parse(fixture()))
        self.assertEqual(calls, [['-j','-a','list','tables'], ['-j','-a','list','chain','inet',T.name,'output'], ['-j','-a','list','tables']])

    def test_read_rejects_changed_identity_after(self):
        replies = iter([inventory(), json.dumps(fixture()), inventory(replace(T, handle=99))])
        with self.assertRaises(InventoryError):
            read_snapshot(lambda args: CompletedProcess(args, 0, next(replies), ''), T, 'out', (4, 6))

    def test_read_failure_or_diagnostics(self):
        for code, stderr in [(1, ''), (0, 'warning')]:
            with self.assertRaises(InventoryError):
                read_snapshot(lambda args: CompletedProcess(args, code, inventory(), stderr), T, 'out', (4, 6))

if __name__ == '__main__': unittest.main()
