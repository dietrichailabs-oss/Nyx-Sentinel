import unittest
from ipaddress import ip_network
from nyx_sentinel.enforcement import build_plan
from nyx_sentinel.ranges import RangeRecord, ListError
from nyx_sentinel.wfp_qa_matrix import prepare_matrix


class WfpQaMatrixTests(unittest.TestCase):
    def setUp(self):
        def record(cidr):
            net = ip_network(cidr)
            return RangeRecord(int(net.network_address), int(net.broadcast_address), net.version)
        self.plan = build_plan([record(x) for x in ("8.8.8.0/29", "8.8.8.16/29",
                            "2606:4700::/125", "2606:4700::10/125")],
                            essential=("8.8.8.2/32", "2606:4700::2/128"))
        self.peers = {"4": {"member_first": "8.8.8.1", "member_second": "8.8.8.17",
                            "gap": "8.8.8.12", "essential": "8.8.8.2"},
                      "6": {"member_first": "2606:4700::1", "member_second": "2606:4700::11",
                            "gap": "2606:4700::c", "essential": "2606:4700::2"}}

    def test_exact_matrix_all_layers_protocols_and_modes(self):
        report = prepare_matrix(self.plan, self.peers)
        self.assertEqual(report["status"], "NOT_EXECUTED")
        self.assertEqual(report["plan_digest"], self.plan.digest)
        self.assertEqual(report["group_sizes"], [1, 32])
        self.assertEqual(report["expected_filters_by_group_size"]["32"], 4)
        self.assertEqual(report["condition_count"], self.plan.prefix_count * 2)
        cases = report["cases"]
        self.assertEqual(len(cases), 32)
        self.assertEqual(len({case["id"] for case in cases}), 32)
        self.assertEqual(sum(case["active"] == "BLOCK" for case in cases), 16)
        self.assertTrue(all(case["baseline"] == case["after_close"] == "DELIVER" for case in cases))
        self.assertEqual({(case["direction"], case["family"], case["protocol"]) for case in cases},
                         {(d, f, p) for d in ("in", "out") for f in (4, 6) for p in ("tcp", "udp")})

    def test_refuses_wrong_or_unexercised_peer_roles(self):
        for role, address in (("member_second", "8.8.8.0"), ("gap", "8.8.8.4"),
                              ("gap", "8.8.8.30"), ("essential", "8.8.8.13")):
            with self.subTest(role=role, address=address):
                peers = {family: dict(values) for family, values in self.peers.items()}
                peers["4"][role] = address
                with self.assertRaises((ListError, ValueError)):
                    prepare_matrix(self.plan, peers)
