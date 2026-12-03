import unittest
import json
from tempfile import TemporaryDirectory
from pathlib import Path
from hashlib import sha256
from ipaddress import ip_network
from nyx_sentinel.enforcement import build_plan
from nyx_sentinel.ranges import RangeRecord, ListError
from nyx_sentinel.wfp_qa_matrix import prepare_matrix, prepare_candidate
from nyx_sentinel.lab_control import decode_plan
from tools.prepare_wfp_candidate import write_candidate, verify_candidate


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

    def candidate_spec(self):
        return {"blocked_prefixes": ["8.8.8.0/29", "8.8.8.16/29",
                                    "2606:4700::/125", "2606:4700::10/125"],
                "essential": ["8.8.8.2/32", "2606:4700::2/128"],
                "lease_seconds": 60, "peers": self.peers}

    def test_candidate_exact_plan_and_essential_subtraction(self):
        spec = self.candidate_spec()
        plan, matrix = prepare_candidate(spec)
        self.assertEqual(plan, self.plan)
        self.assertEqual(matrix, prepare_matrix(plan, self.peers))
        spec["essential"] = ["8.8.8.30/32", "2606:4700::2/128"]
        spec["peers"] = {k: dict(v) for k, v in self.peers.items()}
        spec["peers"]["4"]["essential"] = "8.8.8.30"
        with self.assertRaisesRegex(ListError, "subtracted from original"):
            prepare_candidate(spec)

    def test_candidate_requires_exact_bounded_inputs(self):
        for changed in ({"lease_seconds": 301}, {"blocked_prefixes": ["0.0.0.0/0"]},
                        {"essential": []}, {"extra": True}):
            with self.subTest(changed=changed), self.assertRaises((ListError, ValueError)):
                prepare_candidate(dict(self.candidate_spec(), **changed))

    def test_candidate_local_bundle_is_held_and_exclusive(self):
        with TemporaryDirectory() as tmp:
            out = Path(tmp) / "held"
            receipt = write_candidate(self.candidate_spec(), out)
            self.assertEqual(receipt["status"], "NOT_EXECUTED")
            self.assertEqual(receipt["release"], "BLOCKED")
            plan = decode_plan((out / "plan.json").read_bytes())
            self.assertEqual(plan.digest, receipt["plan_digest"])
            self.assertEqual(json.loads((out / "matrix.json").read_text())["plan_digest"], plan.digest)
            for name, digest in receipt["files"].items():
                self.assertEqual(sha256((out / name).read_bytes()).hexdigest(), digest)
            with self.assertRaises(FileExistsError):
                write_candidate(self.candidate_spec(), out)
            bad = Path(tmp) / "bad"
            with self.assertRaises(ListError):
                write_candidate(dict(self.candidate_spec(), essential=[]), bad)
            self.assertFalse(bad.exists())

    def test_candidate_preflight_reconstructs_and_pins_exact_bundle(self):
        with TemporaryDirectory() as tmp:
            out = Path(tmp) / "held"
            spec = self.candidate_spec()
            receipt = write_candidate(spec, out)
            pin = sha256((out / "receipt.json").read_bytes()).hexdigest()
            self.assertEqual(verify_candidate(spec, out, pin), receipt)
            with self.assertRaises(ValueError):
                verify_candidate(spec, out, "0" * 64)
            with self.assertRaises(ValueError):
                verify_candidate(dict(spec, lease_seconds=61), out, pin)
            for name in ("plan.json", "matrix.json", "receipt.json"):
                with self.subTest(name=name):
                    path = out / name
                    original = path.read_bytes()
                    path.write_bytes(original + b" ")
                    with self.assertRaises(ValueError):
                        verify_candidate(spec, out, pin)
                    path.write_bytes(original)
            extra = out / "unexpected.txt"
            extra.write_text("extra")
            with self.assertRaises(ValueError):
                verify_candidate(spec, out, pin)
            extra.unlink()
            (out / "matrix.json").unlink()
            with self.assertRaises(ValueError):
                verify_candidate(spec, out, pin)
