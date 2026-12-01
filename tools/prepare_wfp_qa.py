#!/usr/bin/env python3
"""Write a new offline comparison matrix; no firewall, network or subprocess calls."""
import argparse
import json
from pathlib import Path
from nyx_sentinel.lab_control import load_approved_plan, _unique_pairs
from nyx_sentinel.wfp_qa_matrix import prepare_matrix


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("--approve-digest", required=True, help="reviewed semantic plan digest; not execution authorization")
    parser.add_argument("--peers", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    with args.peers.open("rb") as stream:
        raw = stream.read(4097)
    if len(raw) > 4096:
        parser.error("peer manifest exceeds byte budget")
    peers = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs)
    result = prepare_matrix(load_approved_plan(args.plan, args.approve_digest), peers)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write("\n")


if __name__ == "__main__":
    main()
