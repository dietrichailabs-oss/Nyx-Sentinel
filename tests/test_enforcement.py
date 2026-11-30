"""Pure shared planner and renderer regressions: no native firewall writes."""
from dataclasses import replace
from ipaddress import ip_address, ip_network
import random
import unittest
from nyx_sentinel.enforcement import build_plan, render_nft, render_wfp, validate_plan
from nyx_sentinel.ranges import parse_list, RangeRecord, ListError

TABLE = 'nyx_sentinel_0123456789abcdef'

def make(raw=b'8.8.8.0/24\n2606:4700::/48', **kwargs):
    kwargs.setdefault('essential', ['8.8.8.8', '192.168.1.1', '2606:4700::1'])
    return build_plan(parse_list(raw), **kwargs)

def hit(plan, addr):
    a = ip_address(addr)
    return any(a in ip_network(p) for p in (plan.ipv4 if a.version == 4 else plan.ipv6))

class EnforcementTests(unittest.TestCase):
    def test_ipv4_ipv6_exceptions(self):
        p = make(exceptions=['8.8.8.32/27', '2606:4700:0:1::/64'])
        for a in ['8.8.8.8','8.8.8.32','8.8.8.63','2606:4700::1','2606:4700:0:1::2']:
            self.assertFalse(hit(p,a))
        for a in ['8.8.8.7','8.8.8.9','8.8.8.31','8.8.8.64','2606:4700::2']:
            self.assertTrue(hit(p,a))
        self.assertEqual(validate_plan(p), p)

    def test_protected_subtraction(self):
        p = make(b'192.168.0.0/16\n8.8.8.8/31\nfc00::/32\n2606:4700::2/127')
        self.assertEqual(p.ipv4, ('8.8.8.9/32',))
        self.assertFalse(hit(p,'192.168.1.1'))
        self.assertFalse(hit(p,'fc00::123'))

    def test_dedupe_and_deterministic_digest(self):
        a = make(b'8.8.8.0/25\n8.8.8.128/25\n8.8.8.64/26')
        b = make(b'8.8.8.0/24\n8.8.8.0/24', directions=['out','in'])
        self.assertEqual(a,b)
        self.assertEqual(a.digest,b.digest)

    def test_essential_required(self):
        for invalid in ([], '8.8.8.8', ['8.8.8.1/24'], ['8.8.8.8; drop']):
            with self.subTest(invalid=invalid), self.assertRaises(ListError):
                make(essential=invalid)

    def test_lease_and_direction_bounds(self):
        for lease in [0,4,301,60.5,True]:
            with self.subTest(lease=lease), self.assertRaises(ListError):
                make(lease_seconds=lease)
        for directions in [[], ['in','in'], ['forward'], 'in']:
            with self.subTest(directions=directions), self.assertRaises(ListError):
                make(directions=directions)

    def test_broad_block_rejected(self):
        for raw in [b'0.0.0.0/0',b'::/0',b'8.0.0.0/7']:
            with self.subTest(raw=raw), self.assertRaises(ListError):
                make(raw)

    def test_entirely_exempt_plan_rejected(self):
        with self.assertRaises(ListError):
            make(b'8.8.8.8')

    def test_feed_allow_not_silent_global_override(self):
        a = int(ip_address('8.8.4.4'))
        p = build_plan([RangeRecord(a,a,4), RangeRecord(a,a,4,action='allow')],essential=['8.8.8.8'])
        self.assertTrue(hit(p,'8.8.4.4'))

    def test_forged_plan_rejected(self):
        p=make()
        for bad in [replace(p, ipv4=('8.8.8.0/24',)), replace(p,ipv6=('::/0',)),
                    replace(p,essential=()), replace(p,protected=()), replace(p,lease_seconds=999),
                    replace(p,ipv4=('8.8.8.9/32; flush ruleset',)), replace(p,ipv4=('2606:4700::2/128',))]:
            with self.subTest(bad=bad), self.assertRaises(ListError):
                render_nft(bad,TABLE)

    def test_nft_scope_and_no_permit_override(self):
        output=render_nft(make(),TABLE)
        self.assertTrue(output.startswith(f'create table inet {TABLE}\n'))
        for text in ('flags interval,timeout','timeout 60s','hook input','hook output','ip saddr','ip daddr','ip6 saddr','ip6 daddr','counter drop'):
            self.assertIn(text,output)
        for forbidden in ('flush ruleset','delete table',' accept\n','jump','redirect'):
            self.assertNotIn(forbidden,output)
        with self.assertRaises(ListError):
            render_nft(make(),'filter; flush ruleset')

    def test_outbound_only(self):
        p=make(directions=['out'])
        self.assertNotIn('hook input',render_nft(p,TABLE))
        self.assertNotIn('\nin ',render_wfp(p))

    def test_wfp_protocol(self):
        p=make()
        output=render_wfp(p).splitlines()
        self.assertEqual(output[0],f'NYX_SENTINEL_LAB_V2 60 {p.prefix_count*2}')
        self.assertEqual(len(output)-1,p.prefix_count*2)
        self.assertNotIn('8.8.8.8/32',output)

    def test_large_plan_nft_chunks_wfp_cap(self):
        start=int(ip_address('11.0.0.0'))
        records=[RangeRecord(start+i*2,start+i*2,4) for i in range(2100)]
        p=build_plan(records,essential=['8.8.8.8'])
        self.assertEqual(p.prefix_count,2100)
        self.assertEqual(render_nft(p,TABLE).count('add element'),9)
        with self.assertRaises(ListError): render_wfp(p)

    def test_interval_subtraction_random_oracle(self):
        rng=random.Random(424242)
        base=int(ip_address('8.8.4.0'))
        for _ in range(40):
            intervals=[sorted(rng.sample(range(256),2)) for _ in range(8)]
            holes=set(rng.sample(range(256),20))
            records=[RangeRecord(base+a,base+b,4) for a,b in intervals]
            expected={x for a,b in intervals for x in range(a,b+1)}-holes
            p=build_plan(records,essential=['8.8.8.8'],exceptions=[str(ip_address(base+x)) for x in holes])
            actual={int(a)-base for net in map(ip_network,p.ipv4) for a in net}
            self.assertEqual(actual,expected)
            self.assertEqual(validate_plan(p),p)

if __name__=='__main__': unittest.main()
