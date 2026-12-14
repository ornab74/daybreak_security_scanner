#!/usr/bin/env python3
"""Offline Orchestra receipt builder for local Codex or imported transcripts.

This does not call a model. It applies Daybreak's structural feedback,
chromographic controller, stage hashes, and continuation metrics to an explicit
transcript so local/CLI work can be reviewed in the same GUI evidence system.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from main import orchestra_gradient_ratings, orchestra_rgb_profile, orchestra_robot_feedback
from poc_artifact_store import PocArtifactStore


def build_receipt(document: dict) -> dict:
    stages = document.get("stages")
    if not isinstance(stages, list) or not 1 <= len(stages) <= 9:
        raise ValueError("Replay requires between one and nine stages.")
    enriched = []
    for index, source in enumerate(stages, 1):
        if not isinstance(source, dict):
            raise ValueError("Every replay stage must be an object.")
        output = str(source.get("output", "")).strip()
        if not output or len(output) > 20_000:
            raise ValueError("Each replay output must contain 1 to 20,000 characters.")
        stage = {
            "stage": str(source.get("stage") or f"local_stage_{index}")[:100],
            "role": str(source.get("role") or "Local Codex")[:100],
            "model": str(source.get("model") or "local-codex")[:200],
            "effort": str(source.get("effort") or "high")[:30],
            "output": output,
            "sha256": hashlib.sha256(output.encode()).hexdigest(),
            "stream": {"complete": True, "source": "offline-replay"},
        }
        stage["robot_feedback"] = orchestra_robot_feedback(stage)
        enriched.append(stage)
    feedback = [stage["robot_feedback"] for stage in enriched]
    return {
        "schema": "daybreak.orchestra-offline-replay.v1",
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "engine": "offline-local-codex-replay",
        "network_calls": 0,
        "objective": str(document.get("objective", ""))[:2000],
        "context_digest": hashlib.sha256(str(document.get("context", "")).encode()).hexdigest(),
        "stages": enriched,
        "gradient": orchestra_gradient_ratings(enriched),
        "controller": orchestra_rgb_profile(feedback),
        "conclusion": str(document.get("conclusion", ""))[:4000],
        "note": "Structural feedback is not a vulnerability truth score.",
    }


def store_receipt(name: str, value: dict) -> str:
    """Keep replay details in authenticated AES-GCM SQLite rows."""
    payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    logical_name = name if name.endswith(".json") else name + ".json"
    store = PocArtifactStore()
    receipt = store.put(
        "orchestra-replays", f"receipts/{logical_name}", payload, media_type="application/json"
    )
    if store.read("orchestra-replays", receipt["artifact_id"]) != payload:
        raise RuntimeError("Encrypted replay receipt did not verify.")
    return "vault:orchestra-replays:" + receipt["artifact_id"]


def cli(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Build an offline Daybreak Orchestra replay receipt.")
    parser.add_argument("transcript", type=Path)
    parser.add_argument("--output", required=True, type=Path,
                        help="Logical receipt name; no plaintext output file is written")
    args = parser.parse_args(argv)
    document = json.loads(args.transcript.read_text(encoding="utf-8"))
    receipt = build_receipt(document)
    reference = store_receipt(args.output.name, receipt)
    print(json.dumps({"vault_ref": reference, "stages": len(receipt["stages"]),
                      "gradient": receipt["gradient"], "controller": receipt["controller"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(cli())
