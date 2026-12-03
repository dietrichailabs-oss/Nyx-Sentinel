#!/usr/bin/env python3
"""Create a local, held WFP plan and matrix from explicit isolated-lab inputs."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import stat
from nyx_sentinel.lab_control import encode_plan, _unique_pairs
from nyx_sentinel.wfp_qa_matrix import prepare_candidate


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("ascii")


def candidate_payloads(spec):
    plan, matrix = prepare_candidate(spec)
    payloads = {"plan.json": encode_plan(plan), "matrix.json": json_bytes(matrix)}
    receipt = {"status": "NOT_EXECUTED", "release": "BLOCKED",
               "scope": "local review only; no native execution or authorization",
               "plan_digest": plan.digest,
               "files": {name: sha256(raw).hexdigest() for name, raw in payloads.items()}}
    return payloads, receipt


def write_candidate(spec, output):
    payloads, receipt = candidate_payloads(spec)
    output.mkdir(exist_ok=False)
    for name, raw in payloads.items():
        with (output / name).open("xb") as stream:
            stream.write(raw)
    # A missing receipt is an incomplete bundle, not approval.
    with (output / "receipt.json").open("xb") as stream:
        stream.write(json_bytes(receipt))
    return receipt


def verify_candidate(spec, output, approved_receipt_sha256):
    """Read-only exact reconstruction against an independently pinned receipt.

    This is not authorization, durable custody or native evidence.
    """
    if (type(approved_receipt_sha256) is not str or
            re.fullmatch(r"[a-f0-9]{64}", approved_receipt_sha256) is None):
        raise ValueError("invalid independently reviewed receipt SHA-256")
    payloads, receipt = candidate_payloads(spec)
    raw_receipt = json_bytes(receipt)
    if sha256(raw_receipt).hexdigest() != approved_receipt_sha256:
        raise ValueError("reviewed receipt SHA-256 does not match reconstructed candidate")
    expected = dict(payloads, **{"receipt.json": raw_receipt})
    def require_plain(path, kind):
        info = path.lstat()
        if (not kind(info.st_mode) or
                getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise ValueError("candidate path is not a plain file or directory")
    require_plain(output, stat.S_ISDIR)
    if {entry.name for entry in output.iterdir()} != set(expected):
        raise ValueError("unexpected or incomplete candidate inventory")
    for name, raw in expected.items():
        path = output / name
        require_plain(path, stat.S_ISREG)
        with path.open("rb") as stream:
            if stream.read(len(raw) + 1) != raw:
                raise ValueError("candidate bytes do not match independently reviewed reconstruction")
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path, help="local explicit peer/prefix manifest")
    parser.add_argument("output", type=Path, help="new local directory; no existing output")
    parser.add_argument("--verify-receipt-sha256", help="read-only verification against an independently reviewed lowercase receipt SHA-256")
    args = parser.parse_args()
    with args.candidate.open("rb") as stream:
        raw = stream.read(16385)
    if not 0 < len(raw) <= 16384:
        parser.error("candidate manifest exceeds byte budget or is empty")
    spec = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs)
    if args.verify_receipt_sha256 is not None:
        receipt = verify_candidate(spec, args.output, args.verify_receipt_sha256)
        print(json.dumps({"verification": "EXACT_LOCAL_RECONSTRUCTION", **receipt}, sort_keys=True))
    else:
        receipt = write_candidate(spec, args.output)
        print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
