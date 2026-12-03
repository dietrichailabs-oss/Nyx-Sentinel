#!/usr/bin/env python3
"""Create a local, held WFP plan and matrix from explicit isolated-lab inputs."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from nyx_sentinel.lab_control import encode_plan, _unique_pairs
from nyx_sentinel.wfp_qa_matrix import prepare_candidate


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("ascii")


def write_candidate(spec, output):
    plan, matrix = prepare_candidate(spec)
    payloads = {"plan.json": encode_plan(plan), "matrix.json": json_bytes(matrix)}
    receipt = {"status": "NOT_EXECUTED", "release": "BLOCKED",
               "scope": "local review only; no native execution or authorization",
               "plan_digest": plan.digest,
               "files": {name: sha256(raw).hexdigest() for name, raw in payloads.items()}}
    output.mkdir(exist_ok=False)
    for name, raw in payloads.items():
        with (output / name).open("xb") as stream:
            stream.write(raw)
    # A missing receipt is an incomplete bundle, not approval.
    with (output / "receipt.json").open("xb") as stream:
        stream.write(json_bytes(receipt))
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path, help="local explicit peer/prefix manifest")
    parser.add_argument("output", type=Path, help="new local directory; no existing output")
    args = parser.parse_args()
    with args.candidate.open("rb") as stream:
        raw = stream.read(16385)
    if not 0 < len(raw) <= 16384:
        parser.error("candidate manifest exceeds byte budget or is empty")
    spec = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs)
    receipt = write_candidate(spec, args.output)
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
