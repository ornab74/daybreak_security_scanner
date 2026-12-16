"""Encrypted, metadata-only archive of paused Orchestra missions.

The validation fleet and POC vault remain in their own local stores. An archive
contains no candidate source, AWS command output, or executable runner.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from platformdirs import user_data_dir

from poc_artifact_store import PocArtifactStore


SCHEMA = "daybreak.past-orchestra.v1"
LOGICAL_PATH = "orchestra/past.json"
MAX_ENTRIES = 32
DEFAULT_DATA_DIR = Path(user_data_dir("DaybreakSecurityScanner", "Local"))
CONFIG_FIELDS = ("scout_model", "scout_effort", "challenger_model",
                 "challenger_effort", "objective", "max_turns", "swarm_mode",
                 "pause_policy", "focused_context_tokens", "checkpoint_reserve_tokens",
                 "focus_candidate_id")
GITLAB_LEADS = (
    {"namespace": "gitlab-registry-protected-tags",
     "title": "GitLab protected registry tag push bypass",
     "severity": "Medium",
     "gate": "A complete older POC exists; a High claim needs current Rails-to-registry path evidence and matched controls."},
    {"namespace": "gitlab-scan-profile-transfer",
     "title": "GitLab cross-root scan-profile transfer",
     "severity": "Unknown",
     "gate": "Stale authorization was observed; analyzer execution and High impact remain unproven."},
)


def _config(value: object) -> dict[str, Any]:
    source = value if isinstance(value, dict) else {}
    result: dict[str, Any] = {}
    for key in CONFIG_FIELDS:
        item = source.get(key)
        if key == "max_turns":
            if type(item) is int and item in {3, 5, 7, 9}:
                result[key] = item
        elif key in {"focused_context_tokens", "checkpoint_reserve_tokens"}:
            if type(item) is int and 512 <= item <= 48_000:
                result[key] = item
        elif isinstance(item, str) and item.strip():
            result[key] = item.strip()[:4_000 if key == "objective" else 120]
    return result


def _summary(value: object) -> dict[str, int]:
    if not isinstance(value, dict):
        return {}
    return {str(key)[:64]: min(int(number), 1_000_000)
            for key, number in value.items()
            if isinstance(key, str) and type(number) is int and 0 <= number <= 1_000_000}


def fleet_summary(data_dir: Path = DEFAULT_DATA_DIR) -> dict[str, int]:
    """A read-only count snapshot; never include case IDs or candidate text."""
    db_path = Path(data_dir) / "poc-fleet.sqlite3"
    if not db_path.is_file() or db_path.is_symlink():
        return {}
    try:
        with sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True,
                             timeout=3) as db:
            states = dict(db.execute(
                "SELECT state,COUNT(*) FROM validation_cases GROUP BY state"))
            approved = db.execute(
                "SELECT COUNT(*) FROM candidates WHERE review_state='approved' "
                "AND execution_state='ready'").fetchone()[0]
        return {**{str(key): int(value) for key, value in states.items()},
                "approved_ready": int(approved)}
    except sqlite3.Error:
        return {}


def gitlab_lead_metadata(data_dir: Path = DEFAULT_DATA_DIR) -> list[dict[str, Any]]:
    """Return two reviewed lead labels and encrypted vault references, never source bytes."""
    vault = PocArtifactStore(Path(data_dir) / "daybreak-vault.sqlite3")
    result: list[dict[str, Any]] = []
    for lead in GITLAB_LEADS:
        rows = vault.list(lead["namespace"])
        source_count = sum(str(row.get("logical_path") or "").endswith(
            (".go", ".rb", ".py")) for row in rows)
        if not rows or not source_count:
            raise ValueError(f"Encrypted GitLab lead {lead['namespace']} has no source artifact.")
        result.append({**lead, "artifact_count": len(rows), "source_count": source_count})
    return result


class PastOrchestraStore:
    """Keep a small authenticated archive index in the local AES-GCM vault."""

    def __init__(self, data_dir: Path = DEFAULT_DATA_DIR):
        self.data_dir = Path(data_dir)
        self.vault = PocArtifactStore(self.data_dir / "daybreak-vault.sqlite3")
        self.lock_path = self.data_dir / "past-orchestra.lock"

    def list(self) -> list[dict[str, Any]]:
        try:
            raw = self.vault.read_latest("workspace", LOGICAL_PATH)
        except KeyError:
            return []
        if len(raw) > 256_000:
            raise ValueError("Past Orchestra archive is too large.")
        payload = json.loads(raw)
        if (not isinstance(payload, dict) or payload.get("schema") != SCHEMA or
                not isinstance(payload.get("entries"), list) or
                len(payload["entries"]) > MAX_ENTRIES):
            raise ValueError("Past Orchestra archive schema is invalid.")
        entries = payload["entries"]
        for entry in entries:
            if (not isinstance(entry, dict) or
                    not isinstance(entry.get("archive_id"), str) or
                    not isinstance(entry.get("title"), str) or
                    not isinstance(entry.get("archived_at"), str) or
                    not isinstance(entry.get("status"), str) or
                    not isinstance(entry.get("config"), dict) or
                    not isinstance(entry.get("summary"), dict)):
                raise ValueError("Past Orchestra entry is invalid.")
        return entries

    def archive(self, *, title: str, mission_kind: str,
                config: dict[str, Any] | None = None,
                summary: dict[str, int] | None = None) -> dict[str, Any]:
        clean_title = " ".join(str(title).split())[:160]
        clean_kind = str(mission_kind).strip().casefold()
        if not clean_title or clean_kind not in {"kvm", "gitlab", "other"}:
            raise ValueError("A named, supported mission is required.")
        clean_config = _config(config)
        clean_summary = _summary(summary)
        self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self.lock_path.open("a+") as lock:
            os.chmod(self.lock_path, 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX)
            entries = self.list()
            signature = hashlib.sha256(json.dumps(
                [clean_title, clean_kind, clean_config, clean_summary],
                sort_keys=True).encode()).hexdigest()
            if entries and entries[0].get("signature") == signature:
                return entries[0]
            entry = {
                "archive_id": uuid.uuid4().hex,
                "title": clean_title,
                "mission_kind": clean_kind,
                "archived_at": datetime.now(timezone.utc).isoformat(),
                "status": "Archived",
                "config": clean_config,
                "summary": clean_summary,
                "signature": signature,
            }
            payload = json.dumps({"schema": SCHEMA,
                                  "entries": [entry, *entries][:MAX_ENTRIES]},
                                 sort_keys=True, ensure_ascii=False).encode("utf-8")
            self.vault.put("workspace", LOGICAL_PATH, payload,
                           media_type="application/json")
            return entry

    def get(self, archive_id: str) -> dict[str, Any]:
        if not isinstance(archive_id, str) or len(archive_id) != 32:
            raise KeyError(archive_id)
        for entry in self.list():
            if entry["archive_id"] == archive_id:
                return entry
        raise KeyError(archive_id)
