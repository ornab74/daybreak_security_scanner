"""SQLite and private receipt persistence for Daybreak validation."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from poc_fleet import FleetStore

VALIDATION_SCHEMA = """
CREATE TABLE IF NOT EXISTS validation_cases (
 id TEXT PRIMARY KEY, cluster_key TEXT NOT NULL UNIQUE, representative_id TEXT NOT NULL,
 member_ids_json TEXT NOT NULL, member_count INTEGER NOT NULL, priority REAL NOT NULL,
 state TEXT NOT NULL DEFAULT 'queued', disposition TEXT NOT NULL DEFAULT 'deferred',
 method TEXT NOT NULL DEFAULT '', evidence_json TEXT NOT NULL DEFAULT '{}',
 token_cost_usd REAL NOT NULL DEFAULT 0, created_at REAL NOT NULL, updated_at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS idx_validation_priority ON validation_cases(state,priority DESC);
CREATE TABLE IF NOT EXISTS validation_leases (
 case_id TEXT PRIMARY KEY REFERENCES validation_cases(id) ON DELETE CASCADE,
 owner TEXT NOT NULL, phase TEXT NOT NULL, lease_until REAL NOT NULL,
 created_at REAL NOT NULL, updated_at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS idx_validation_leases_until ON validation_leases(lease_until);
CREATE TABLE IF NOT EXISTS validation_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT NOT NULL,
 owner TEXT NOT NULL, phase TEXT NOT NULL, kind TEXT NOT NULL,
 detail TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS idx_validation_events_case ON validation_events(case_id,id DESC);
CREATE TABLE IF NOT EXISTS harness_family_preflights (
 family_key TEXT NOT NULL, workload TEXT NOT NULL, receipt_path TEXT NOT NULL,
 passed INTEGER NOT NULL, observed_at REAL NOT NULL, details_json TEXT NOT NULL DEFAULT '{}',
 PRIMARY KEY(family_key,workload));
CREATE INDEX IF NOT EXISTS idx_harness_family_preflights_seen ON harness_family_preflights(observed_at DESC);
CREATE TABLE IF NOT EXISTS harness_family_runs (
 family_key TEXT NOT NULL, workload TEXT NOT NULL, owner TEXT NOT NULL,
 lease_until REAL NOT NULL, PRIMARY KEY(family_key,workload));
CREATE TABLE IF NOT EXISTS aws_node_slots (
 owner TEXT PRIMARY KEY, lease_until REAL NOT NULL);
CREATE TABLE IF NOT EXISTS warm_node_command_slots (
 instance_id TEXT PRIMARY KEY, owner TEXT NOT NULL,
 lease_until REAL NOT NULL, updated_at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS idx_warm_node_command_until ON warm_node_command_slots(lease_until);
CREATE TABLE IF NOT EXISTS mission_harness_families (
 mission_id TEXT NOT NULL, family_key TEXT NOT NULL, label TEXT NOT NULL,
 keywords_json TEXT NOT NULL DEFAULT '[]', vector_json TEXT NOT NULL DEFAULT '[]',
 confidence REAL NOT NULL DEFAULT 0, source TEXT NOT NULL DEFAULT 'grouping-gate',
 status TEXT NOT NULL DEFAULT 'proposed', created_at REAL NOT NULL, updated_at REAL NOT NULL,
 PRIMARY KEY(mission_id,family_key));
CREATE INDEX IF NOT EXISTS idx_mission_harness_families ON mission_harness_families(mission_id,status,updated_at DESC);
CREATE TABLE IF NOT EXISTS harness_template_tasks (
 family_key TEXT PRIMARY KEY, label TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'queued',
 owner TEXT NOT NULL DEFAULT '', spec_json TEXT NOT NULL DEFAULT '{}', created_at REAL NOT NULL,
 updated_at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS idx_harness_template_tasks_state ON harness_template_tasks(state,updated_at);
"""


class ValidationRepository:
    def __init__(self, store: FleetStore, data_dir: Path | None = None):
        self.store = store
        self.data_dir = Path(data_dir or store.path.parent)
        self.receipt_dir = self.data_dir / "aws-kvm"

    def connect(self):
        return self.store.connect()

    def read_json(self, path: Path) -> dict[str, Any]:
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError):
            return {}

    def write_json(self, path: Path, value: dict[str, Any]) -> None:
        atomic_private_json(path, value)


def atomic_private_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, sort_keys=True, indent=2), encoding="utf-8")
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)
