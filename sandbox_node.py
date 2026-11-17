from __future__ import annotations

"""Fixed-command server endpoint for a dedicated Daybreak gVisor validation node."""

import argparse
import json
import os
from pathlib import Path
import socket
import sys
import tempfile

from poc_lab import MAX_BUNDLE_BYTES, LocalGVisorValidator, safe_extract_bundle
from security_invariants import SecurityInvariantCompiler

MAX_STDIN_BYTES = MAX_BUNDLE_BYTES + 2 * 1024 * 1024


def _node_id() -> str:
    return os.environ.get("DAYBREAK_NODE_ID") or socket.gethostname()[:120]


def validate_stdin() -> int:
    with tempfile.TemporaryDirectory(prefix="daybreak-node-") as temp:
        root = Path(temp)
        archive = root / "input.tar.gz"
        total = 0
        with archive.open("wb") as handle:
            while True:
                chunk = sys.stdin.buffer.read(min(1024 * 1024, MAX_STDIN_BYTES - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_STDIN_BYTES:
                    print("bundle too large", file=sys.stderr)
                    return 2
                handle.write(chunk)
        try:
            job, source = safe_extract_bundle(archive, root / "job")
            receipt = LocalGVisorValidator(node_id=_node_id()).run(job, source).to_dict()
            contract = SecurityInvariantCompiler.compile(job.to_dict())
            proof = SecurityInvariantCompiler.evaluate(contract, receipt)
            receipt["invariant_contract"] = contract.to_dict()
            receipt["invariant_proof"] = proof.to_dict()
            print(json.dumps(receipt, sort_keys=True, separators=(",", ":")))
            return 0 if proof.gate else 3
        except Exception as exc:
            print(f"validation failed safely: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Daybreak fixed gVisor validation-node command")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("validate-stdin")
    args = parser.parse_args(argv)
    return validate_stdin() if args.command == "validate-stdin" else 2


if __name__ == "__main__":
    raise SystemExit(main())
