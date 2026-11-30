import struct
import unittest
from nyx_sentinel.ranges import ListError, parse_list, RangeIndex
from nyx_sentinel.policy import validate_list


def p2b(version, payload):
    return b"\xff\xff\xff\xffP2B" + bytes([version]) + payload


class FormatTests(unittest.TestCase):
    def test_p2p_attribution(self):
        parsed = parse_list(b"# comment\nCategory One:8.8.8.1-8.8.8.9\nCategory Two:1.1.1.1-1.1.1.5\n", "p2p")
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0].label, "Category One")
        self.assertEqual(validate_list(parsed).blocked, 2)

    def test_p2p_latin1(self):
        parsed = parse_list(b"Andr\xe9:8.8.8.8-8.8.8.8\n", "auto")
        self.assertEqual(parsed[0].label, "Andr\xe9")

    def test_dat_zeropadding_and_allow(self):
        parsed = parse_list(b"008.008.008.008,008.008.008.008,100,Abuse\n"
                            b"001.001.001.001,001.001.001.002,200,Known good\n", "dat")
        verdict = validate_list(parsed)
        self.assertEqual((verdict.blocked, verdict.allowed), (1, 1))
        self.assertEqual(parsed[1].action, "allow")
        self.assertEqual(len(RangeIndex(parsed).lookup("8.8.8.8")), 1)

    def test_cidr_ipv4_ipv6(self):
        parsed = parse_list(b"8.8.8.0/24\n2606:4700:4700::/64\n", "auto")
        verdict = validate_list(parsed)
        self.assertEqual(verdict.families, (4, 6))
        self.assertEqual(len(RangeIndex(parsed).lookup("2606:4700:4700::1111")), 1)

    def test_p2b_version_one(self):
        raw = p2b(1, b"Caf\xe9\x00" + struct.pack(">II", 0x08080808, 0x08080809))
        entries = parse_list(raw, "p2b")
        self.assertEqual(entries[0].label, "Caf\xe9")
        self.assertEqual(validate_list(entries).blocked, 1)

    def test_p2b_version_two(self):
        raw = p2b(2, "Tested✓".encode() + b"\x00" + struct.pack(">II", 0x08080808, 0x08080809))
        self.assertEqual(parse_list(raw)[0].label, "Tested✓")

    def test_p2b_version_three(self):
        body = struct.pack(">I", 2) + b"alpha\x00beta\x00" + struct.pack(">I", 2)
        body += struct.pack(">III", 0, 0x08080808, 0x0808080f)
        body += struct.pack(">III", 1, 0x01010101, 0x0101010f)
        entries = parse_list(p2b(3, body))
        self.assertEqual([entry.label for entry in entries], ["alpha", "beta"])
        self.assertEqual(validate_list(entries).blocked, 2)

    def test_p2b_truncated_and_corrupt_index(self):
        with self.assertRaises(ListError):
            parse_list(p2b(3, struct.pack(">I", 1) + b"label\x00" + struct.pack(">I", 1) +
                           struct.pack(">III", 3, 0x08080808, 0x08080808)))
        with self.assertRaises(ListError):
            parse_list(p2b(3, struct.pack(">I", 0) + struct.pack(">I", 1)))
        with self.assertRaises(ListError):
            parse_list(p2b(1, b"unterminated"))
        with self.assertRaises(ListError):
            parse_list(p2b(4, b"not implemented"))

    def test_bad_text_stop(self):
        for data, fmt in ((b"8.8.8.8\nbad address", "cidr"),
                          (b"Oops:8.8.8.8-8.8.8.7", "p2p"),
                          (b"bad:1.1.1.1-garbage\n", "p2p"),
                          (b"8.8.8.8,8.8.8.8,300,bad", "dat")):
            with self.subTest(data=data), self.assertRaises(ListError):
                parse_list(data, fmt)

    def test_invalid_global_and_broad_ranges(self):
        for data in (b"127.0.0.1", b"10.1.1.1", b"192.168.1.1", b"8.0.0.0/8",
                     b"::1", b"fc00::/64", b"2606:4700::/32", b"0.0.0.0/0"):
            with self.subTest(data=data), self.assertRaises(ListError):
                validate_list(parse_list(data, "cidr"))

    def test_prefix_and_nested_overlaps(self):
        items = parse_list(b"outer:8.8.8.0-8.8.8.255\ninner:8.8.8.1-8.8.8.9\n"
                           b"later:8.8.8.3-8.8.8.3\n", "p2p")
        matches = RangeIndex(items).lookup("8.8.8.4")
        self.assertEqual({x.label for x in matches}, {"outer", "inner"})
        self.assertEqual({x.label for x in RangeIndex(items).lookup("8.8.8.3")},
                         {"outer", "inner", "later"})

    def test_duplicates_reported_without_losing_source(self):
        records = parse_list(b"first:8.8.8.8-8.8.8.8\nsecond:8.8.8.8-8.8.8.8\n", "p2p")
        self.assertEqual(validate_list(records).duplicates, 1)
        self.assertEqual(len(RangeIndex(records).lookup("8.8.8.8")), 2)


if __name__ == "__main__":
    unittest.main()
