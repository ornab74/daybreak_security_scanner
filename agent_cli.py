from __future__ import annotations

"""CLI entrypoint for Daybreak's advanced multi-agent security graph.

Discovery is read-only. Remediation mutates only a temporary safe copy until --apply-final is
explicitly supplied and the full graph reaches a remediated decision.
"""

import argparse
import json
import os
from pathlib import Path
import sys

from agent_graph import AgentGraphConfig, SecurityAgentGraph
from agent_models import DiscoveryRun
from app import DaybreakClient
from poc_lab import LocalGVisorValidator
from provider_store import ProviderStore
from remote_validation import RemoteGVisorValidator, RemoteNode
from secure_store import load_api_key


def _model_client() -> DaybreakClient:
    profile = None
    try:
        profile = ProviderStore().load()
    except Exception:
        profile = None
    if profile is not None:
        return DaybreakClient(
            profile.api_key,
            False,
            model_override=profile.model,
            base_url=profile.base_url,
            protocol=profile.protocol,
        )

    api_key = os.getenv("OPENAI_API_KEY", "").strip() or (load_api_key() or "").strip()
    if not api_key:
        raise RuntimeError(
            "No provider profile/API key is available. Configure Daybreak Provider settings "
            "or set OPENAI_API_KEY."
        )
    return DaybreakClient(
        api_key,
        False,
        model_override=os.getenv("DAYBREAK_MODEL", "gpt-5.6-terra"),
        base_url=os.getenv("DAYBREAK_BASE_URL", "https://api.openai.com/v1"),
        protocol=os.getenv("DAYBREAK_API_PROTOCOL", "responses"),
    )


def _write(path: Path | None, payload: dict) -> None:
    rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    if path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(rendered, encoding="utf-8")
        print(path)
    else:
        print(rendered, end="")


def _validation_backend(args):
    if args.local_gvisor:
        return LocalGVisorValidator(node_id="local-gvisor-agent")
    if args.remote_host:
        node = RemoteNode(
            args.remote_host,
            args.identity_file,
            args.known_hosts,
            args.remote_port,
        )
        return RemoteGVisorValidator(node)
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Daybreak advanced Edge Finder + specialist + patch/retest agent graph"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    discover = sub.add_parser("discover", help="read-only layered edge discovery")
    discover.add_argument("--root", type=Path, required=True)
    discover.add_argument("--task", required=True)
    discover.add_argument("--max-edges", type=int, default=6, choices=range(1, 13))
    discover.add_argument("--output", type=Path)

    remediate = sub.add_parser(
        "remediate",
        help="patch a temporary copy, validate through gVisor, and repatch up to three generations",
    )
    remediate.add_argument("--root", type=Path, required=True)
    remediate.add_argument("--discovery", type=Path, required=True)
    remediate.add_argument("--edge", required=True)
    remediate.add_argument(
        "--validation-image",
        help="administrator-approved immutable OCI image digest; required unless --plan-only",
    )
    mode = remediate.add_mutually_exclusive_group()
    mode.add_argument("--local-gvisor", action="store_true")
    mode.add_argument("--remote-host", help="strict SSH target such as daybreak-runner@203.0.113.10")
    remediate.add_argument("--identity-file", type=Path)
    remediate.add_argument("--known-hosts", type=Path)
    remediate.add_argument("--remote-port", type=int, default=22)
    remediate.add_argument("--plan-only", action="store_true")
    remediate.add_argument(
        "--apply-final",
        action="store_true",
        help="write the final remediated temporary workspace back only after convergence and digest lease check",
    )
    remediate.add_argument("--output", type=Path)

    args = parser.parse_args(argv)

    client = None
    try:
        client = _model_client()
        if args.command == "discover":
            graph = SecurityAgentGraph(
                args.root,
                client,
                config=AgentGraphConfig(max_edges=args.max_edges),
            )
            result = graph.discover(args.task)
            _write(args.output, result.model_dump())
            return 0

        discovery = DiscoveryRun.model_validate_json(args.discovery.read_text(encoding="utf-8"))
        backend = None if args.plan_only else _validation_backend(args)
        if not args.plan_only:
            if backend is None:
                raise ValueError("remediation requires --local-gvisor or --remote-host, or explicit --plan-only")
            if not args.validation_image:
                raise ValueError("--validation-image is required for gVisor remediation testing")
            if args.remote_host and (not args.identity_file or not args.known_hosts):
                raise ValueError("--identity-file and --known-hosts are required for remote gVisor validation")
        if args.apply_final and args.plan_only:
            raise ValueError("--apply-final is forbidden with --plan-only")

        graph = SecurityAgentGraph(args.root, client)
        result = graph.remediate(
            discovery,
            args.edge,
            validation_backend=backend,
            validation_image=args.validation_image,
            apply_final=args.apply_final,
        )
        _write(args.output, result.model_dump())
        return 0 if result.final_status in {"remediated", "remediated-with-residual-risk"} else 3
    except Exception as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    finally:
        if client is not None:
            client.close()


if __name__ == "__main__":
    raise SystemExit(main())
