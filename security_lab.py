from __future__ import annotations

"""Opt-in CLI for Daybreak chromatic security surfaces and isolated PoC validation.

The passive scanner remains non-executing. This CLI is a separate, explicit validation plane.
"""

import argparse
import json
from pathlib import Path
import sys

from chromatic_security import SecuritySurfaceCompiler
from poc_lab import LocalGVisorValidator, PoCJob, SandboxPolicy, create_job
from remote_validation import RemoteGVisorValidator, RemoteNode
from security_evidence_store import SecurityEvidenceStore
from security_invariants import SecurityInvariantCompiler


def load_json(path: Path) -> dict:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return payload


def finding_from_report(report: dict, fingerprint: str) -> dict:
    for finding in report.get("findings", []):
        if isinstance(finding, dict) and str(finding.get("fingerprint") or "") == fingerprint:
            return finding
    raise ValueError(f"finding {fingerprint!r} not present in report")


def add_job_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--fingerprint", required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--image", required=True, help="immutable image: name@sha256:<64 hex>")
    parser.add_argument("--expected-exit", action="append", type=int, default=[])
    parser.add_argument("--timeout", type=int, default=90)
    parser.add_argument("--memory-mb", type=int, default=512)
    parser.add_argument("--cpus", type=float, default=1.0)
    parser.add_argument("argv", nargs=argparse.REMAINDER, help="validation command after --")


def make_job(args: argparse.Namespace) -> PoCJob:
    report = load_json(args.report)
    finding = finding_from_report(report, args.fingerprint)
    argv = list(args.argv)
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        raise ValueError("validation argv is required after --")
    policy = SandboxPolicy(
        timeout_seconds=args.timeout,
        memory_mb=args.memory_mb,
        cpus=args.cpus,
    )
    return create_job(
        finding,
        args.source,
        image=args.image,
        argv=argv,
        expected_exit_codes=tuple(args.expected_exit or [0]),
        policy=policy,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Daybreak isolated security-validation plane")
    sub = parser.add_subparsers(dest="command", required=True)

    surface = sub.add_parser("surface", help="compile scanner findings into chromatic security surfaces")
    surface.add_argument("--report", type=Path, required=True)

    plan = sub.add_parser("plan", help="create a bounded PoC job manifest without executing it")
    add_job_args(plan)
    plan.add_argument("--output", type=Path, required=True)

    local = sub.add_parser("validate-local", help="execute one explicit job through Docker+runsc")
    local.add_argument("--job", type=Path, required=True)
    local.add_argument("--source", type=Path, required=True)
    local.add_argument("--output", type=Path)

    remote = sub.add_parser("validate-remote", help="send one bounded job bundle to a strict SSH validation node")
    remote.add_argument("--job", type=Path, required=True)
    remote.add_argument("--source", type=Path, required=True)
    remote.add_argument("--host", required=True)
    remote.add_argument("--identity-file", type=Path, required=True)
    remote.add_argument("--known-hosts", type=Path, required=True)
    remote.add_argument("--port", type=int, default=22)
    remote.add_argument("--output", type=Path)

    ingest = sub.add_parser("store-ingest", help="ingest a scanner report into the rebuildable chromatic evidence index")
    ingest.add_argument("--db", type=Path, required=True)
    ingest.add_argument("--report", type=Path, required=True)

    receipt = sub.add_parser("store-receipt", help="record a validation receipt and update its finding surface")
    receipt.add_argument("--db", type=Path, required=True)
    receipt.add_argument("--receipt", type=Path, required=True)

    args = parser.parse_args(argv)

    try:
        if args.command == "surface":
            report = load_json(args.report)
            result = [SecuritySurfaceCompiler.compile(f).to_dict() for f in report.get("findings", []) if isinstance(f, dict)]
            print(json.dumps({"version": 1, "surfaces": result}, indent=2, sort_keys=True))
            return 0

        if args.command == "plan":
            job = make_job(args)
            payload = job.to_dict()
            payload["invariant_contract"] = SecurityInvariantCompiler.compile(payload).to_dict()
            args.output.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(args.output)
            return 0

        if args.command in {"validate-local", "validate-remote"}:
            job = PoCJob.from_dict(load_json(args.job))
            if args.command == "validate-local":
                payload = LocalGVisorValidator().run(job, args.source).to_dict()
            else:
                node = RemoteNode(args.host, args.identity_file, args.known_hosts, args.port)
                payload = RemoteGVisorValidator(node).run(job, args.source)
            contract = SecurityInvariantCompiler.compile(job.to_dict())
            payload["invariant_contract"] = contract.to_dict()
            payload["invariant_proof"] = SecurityInvariantCompiler.evaluate(contract, payload).to_dict()
            rendered = json.dumps(payload, indent=2, sort_keys=True) + "\n"
            if args.output:
                args.output.write_text(rendered, encoding="utf-8")
            else:
                print(rendered, end="")
            return 0 if payload["invariant_proof"]["gate"] else 3

        if args.command == "store-ingest":
            store = SecurityEvidenceStore(args.db)
            print(json.dumps(store.ingest_report(load_json(args.report)), sort_keys=True))
            return 0

        if args.command == "store-receipt":
            store = SecurityEvidenceStore(args.db)
            store.record_receipt(load_json(args.receipt))
            print(json.dumps(store.stats(), sort_keys=True))
            return 0
    except Exception as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
