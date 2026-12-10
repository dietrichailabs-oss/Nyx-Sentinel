from itertools import product
from unittest import TestCase

from nyx_sentinel.windows_country_fixture import MAIN, MAIN6, TEST, TEST6, CONTROL, CONTROL6
from tools.windows_country_probe_commands import print_pair


class ProbeCommandsTests(TestCase):
    def test_every_pair_is_receiver_first_with_fixed_reversed_endpoints(self):
        nonce = 'abc123456789abc123456789abc12345'
        for family, protocol, direction, case in product((4, 6), ('tcp', 'udp'), ('in', 'out'),
                                                         ('test-1', 'test-2', 'control')):
            with self.subTest(family=family, protocol=protocol, direction=direction, case=case):
                dut, targets = (MAIN, (*TEST, CONTROL)) if family == 4 else (MAIN6, (*TEST6, CONTROL6))
                peer = targets[('test-1', 'test-2', 'control').index(case)]
                receiver, sender = print_pair(family=family, protocol=protocol, direction=direction,
                                              case=case, nonce=nonce)
                recv_label, send_label = ('DUT', 'PEER') if direction == 'in' else ('PEER', 'DUT')
                recv_ip, send_ip = (dut, peer) if direction == 'in' else (peer, dut)
                self.assertTrue(receiver.startswith(f'{recv_label} receive: '))
                self.assertTrue(sender.startswith(f'{send_label} send: '))
                self.assertIn(f'receive {protocol} --local {recv_ip} --peer {send_ip}', receiver)
                self.assertIn(f'send {protocol} --local {send_ip} --peer {recv_ip}', sender)
                for cmd in (receiver, sender):
                    self.assertIn(f'--port 47836 --nonce {nonce}', cmd)
                    self.assertTrue(cmd.endswith('--isolated-lab'))
