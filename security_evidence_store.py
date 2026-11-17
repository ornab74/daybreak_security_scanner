from __future__ import annotations

"""Rebuildable local evidence index for Daybreak security surfaces and sandbox receipts."""

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Mapping

from chromatic_security import SecuritySurfaceCompiler, rank_surfaces


SCHEMA_VERSION = 1


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class SecurityEvidenceStore:
    """Derived acceleration surface; scanner reports and signed/retained receipts remain authoritative."""

    def __init__(self, path: Path):
        self.path = path.expanduser().resolve()

    def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.path) as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS security_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS security_observations (
                    fingerprint TEXT PRIMARY KEY,
                    rule_id TEXT NOT NULL,
                    engine TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    path TEXT NOT NULL,
                    line INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    validation_status TEXT NOT NULL,
                    l0 TEXT NOT NULL, l1 TEXT NOT NULL, l2 TEXT NOT NULL, l3 TEXT NOT NULL,
                    address BLOB NOT NULL,
                    finding_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_security_l0 ON security_observations(l0);
                CREATE INDEX IF NOT EXISTS idx_security_l1 ON security_observations(l1);
                CREATE INDEX IF NOT EXISTS idx_security_l2 ON security_observations(l2);
                CREATE INDEX IF NOT EXISTS idx_security_l3 ON security_observations(l3);
                CREATE TABLE IF NOT EXISTS validation_receipts (
                    receipt_sha256 TEXT PRIMARY KEY,
                    fingerprint TEXT NOT NULL,
                    job_id TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    runtime TEXT NOT NULL,
                    source_digest TEXT NOT NULL,
                    receipt_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_receipt_fingerprint ON validation_receipts(fingerprint, created_at);
                """
            )
            db.execute(
                "INSERT OR REPLACE INTO security_meta(key,value) VALUES('schema_version',?)",
                (str(SCHEMA_VERSION),),
            )

    def upsert_finding(self, finding: Mapping[str, Any], validation_status: str = "unvalidated") -> dict[str, Any]:
        self.initialize()
        surface = SecuritySurfaceCompiler.compile(finding, validation_status=validation_status)
        payload = dict(finding)
        with sqlite3.connect(self.path) as db:
            db.execute(
                """
                INSERT INTO security_observations(
                    fingerprint,rule_id,engine,severity,confidence,path,line,title,validation_status,
                    l0,l1,l2,l3,address,finding_json,updated_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    rule_id=excluded.rule_id,engine=excluded.engine,severity=excluded.severity,
                    confidence=excluded.confidence,path=excluded.path,line=excluded.line,title=excluded.title,
                    validation_status=excluded.validation_status,l0=excluded.l0,l1=excluded.l1,l2=excluded.l2,
                    l3=excluded.l3,address=excluded.address,finding_json=excluded.finding_json,
                    updated_at=excluded.updated_at
                """,
                (
                    surface.fingerprint, surface.rule_id, surface.engine, surface.severity, surface.confidence,
                    surface.path, surface.line, surface.title, validation_status,
                    surface.l0, surface.l1, surface.l2, surface.l3, surface.address.address,
                    json.dumps(payload, sort_keys=True), _now(),
                ),
            )
        return surface.to_dict()

    def ingest_report(self, report: Mapping[str, Any]) -> dict[str, int]:
        count = 0
        for finding in report.get("findings", []) if isinstance(report, Mapping) else []:
            if isinstance(finding, Mapping):
                self.upsert_finding(finding)
                count += 1
        return {"observations": count}

    def record_receipt(self, receipt: Mapping[str, Any]) -> None:
        self.initialize()
        fingerprint = str(receipt.get("finding_fingerprint") or "")
        receipt_sha = str(receipt.get("receipt_sha256") or "")
        if not fingerprint or not receipt_sha:
            raise ValueError("receipt must contain finding_fingerprint and receipt_sha256")
        outcome = str(receipt.get("outcome") or "inconclusive")
        status = "reproduced" if outcome == "reproduced" else "not-reproduced" if outcome == "not-reproduced" else "inconclusive"
        with sqlite3.connect(self.path) as db:
            db.execute(
                """INSERT OR REPLACE INTO validation_receipts
                   (receipt_sha256,fingerprint,job_id,node_id,outcome,runtime,source_digest,receipt_json,created_at)
                   VALUES(?,?,?,?,?,?,?,?,?)""",
                (
                    receipt_sha, fingerprint, str(receipt.get("job_id") or ""), str(receipt.get("node_id") or ""),
                    outcome, str(receipt.get("runtime") or ""), str(receipt.get("source_digest") or ""),
                    json.dumps(dict(receipt), sort_keys=True), _now(),
                ),
            )
            row = db.execute("SELECT finding_json FROM security_observations WHERE fingerprint=?", (fingerprint,)).fetchone()
        if row:
            self.upsert_finding(json.loads(row[0]), validation_status=status)

    def similar(self, fingerprint: str, limit: int = 8) -> list[dict[str, Any]]:
        self.initialize()
        with sqlite3.connect(self.path) as db:
            rows = db.execute(
                "SELECT finding_json,validation_status,address FROM security_observations ORDER BY updated_at DESC LIMIT 5000"
            ).fetchall()
            target = db.execute(
                "SELECT finding_json,validation_status FROM security_observations WHERE fingerprint=?", (fingerprint,)
            ).fetchone()
        if not target:
            return []
        query = SecuritySurfaceCompiler.compile(json.loads(target[0]), validation_status=target[1])
        surfaces = [SecuritySurfaceCompiler.compile(json.loads(row[0]), validation_status=row[1]) for row in rows]
        return [{"surface": item.to_dict(), "score": score} for item, score in rank_surfaces(query, surfaces, limit=limit)]

    def stats(self) -> dict[str, int]:
        self.initialize()
        with sqlite3.connect(self.path) as db:
            observations = int(db.execute("SELECT COUNT(*) FROM security_observations").fetchone()[0])
            receipts = int(db.execute("SELECT COUNT(*) FROM validation_receipts").fetchone()[0])
        return {"schema_version": SCHEMA_VERSION, "observations": observations, "validation_receipts": receipts}
