import socket
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from native.windows.wfp_packet_probe import probe


class WfpPacketProbeTests(unittest.TestCase):
    def exchange(self, address, family, protocol, send_nonce, expected):
        with socket.socket(family, socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM) as spare:
            spare.bind((address, 0))
            port = spare.getsockname()[1]
        nonce = "1" * 32
        ready = threading.Event()
        with ThreadPoolExecutor(max_workers=1) as pool:
            receiver = pool.submit(probe, "receive", protocol, address, address, port, nonce, 1, ready.set)
            self.assertTrue(ready.wait(2))
            if send_nonce is not None:
                self.assertEqual(probe("send", protocol, address, address, port, send_nonce, 1), "SENT")
            self.assertEqual(receiver.result(timeout=3), expected)

    def test_exact_nonce_delivery_ipv4_and_ipv6_tcp_and_udp(self):
        for addr, family in (("127.0.0.1", socket.AF_INET), ("::1", socket.AF_INET6)):
            for protocol in ("tcp", "udp"):
                with self.subTest(addr=addr, protocol=protocol):
                    self.exchange(addr, family, protocol, "1" * 32, "DELIVERED")

    def test_silence_and_wrong_nonce_are_distinct(self):
        self.exchange("127.0.0.1", socket.AF_INET, "udp", None, "NO_DELIVERY")
        self.exchange("127.0.0.1", socket.AF_INET, "udp", "2" * 32, "INCONCLUSIVE")

    def test_endpoint_and_timeout_validation(self):
        for local, peer, timeout in (("0.0.0.0", "127.0.0.1", 1),
                                     ("127.0.0.1", "::1", 1),
                                     ("::1", "::1", 21)):
            with self.subTest(local=local, peer=peer), self.assertRaises(ValueError):
                probe("send", "udp", local, peer, 45000, "1" * 32, timeout)
