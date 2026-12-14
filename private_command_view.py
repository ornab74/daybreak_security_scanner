"""Explicit, in-memory viewing of encrypted managed-command output."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from poc_artifact_store import PocArtifactStore
from secure_store import SecureStoreError


_COMMAND_ID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\Z")
_CANDIDATE_ID = re.compile(r"poc-[0-9a-f]{16}\Z")
_ARTIFACT_ID = re.compile(r"[0-9a-f]{32}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def read_private_command_output(data_dir: Path, reference: dict[str, Any]) -> dict[str, str]:
    """Read a receipt's authenticated output only when a reviewer asks to view it."""
    command_id = str(reference.get("command_id") or "")
    candidate_id = str(reference.get("candidate_id") or "")
    artifact_id = str(reference.get("artifact_id") or "")
    digest = str(reference.get("sha256") or "")
    logical_path = str(reference.get("logical_path") or "")
    if (not _COMMAND_ID.fullmatch(command_id) or
            not _CANDIDATE_ID.fullmatch(candidate_id) or
            not _ARTIFACT_ID.fullmatch(artifact_id) or
            not _SHA256.fullmatch(digest) or
            logical_path != f"logs/managed-command-{command_id}.json"):
        raise SecureStoreError("Private command output reference is invalid.")

    store = PocArtifactStore(Path(data_dir) / "daybreak-vault.sqlite3")
    matching = [item for item in store.list(candidate_id)
                if item["artifact_id"] == artifact_id and
                item["logical_path"] == logical_path and item["sha256"] == digest]
    if len(matching) != 1:
        raise SecureStoreError("Private command output provenance does not match.")
    raw = store.read(candidate_id, artifact_id)
    if len(raw) > 64_000 or hashlib.sha256(raw).hexdigest() != digest:
        raise SecureStoreError("Private command output size or digest is invalid.")
    try:
        output = json.loads(raw)
    except (UnicodeDecodeError, ValueError) as exc:
        raise SecureStoreError("Private command output JSON is invalid.") from exc
    if (not isinstance(output, dict) or set(output) != {"stdout", "stderr"} or
            not all(isinstance(output[key], str) for key in ("stdout", "stderr"))):
        raise SecureStoreError("Private command output payload is invalid.")
    return output
