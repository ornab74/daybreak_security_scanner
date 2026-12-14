"""Atomic validation queue and lease coordination."""
from __future__ import annotations
import hashlib
import json
import re
import time
from typing import Any, Callable
from poc_fleet import FleetStore

class ValidationQueueLeaseManager:
    def __init__(self, store: FleetStore, metrics: Callable[[], dict[str, Any]]):
        self.store = store
        self.metrics = metrics

    def claim_family_preflight(self, family_key: str, workload: str, owner: str) -> bool:
        """Reserve one family/workload across independently running controllers."""
        now = time.time()
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM harness_family_runs WHERE lease_until<=?", (now,))
            if db.execute("SELECT 1 FROM harness_family_runs WHERE family_key=? AND workload=?",
                          (family_key, workload)).fetchone():
                db.commit()
                return False
            db.execute("INSERT INTO harness_family_runs VALUES(?,?,?,?)",
                       (family_key, workload, owner, now + 1800))
            db.commit()
            return True


    def release_family_preflight(self, family_key: str, workload: str, owner: str) -> None:
        with self.store.connect() as db:
            db.execute("DELETE FROM harness_family_runs WHERE family_key=? AND workload=? AND owner=?",
                       (family_key, workload, owner))
            db.commit()


    def claim_aws_node_slot(self, owner: str, *, max_nodes: int = 2) -> bool:
        if not 1 <= max_nodes <= 8:
            raise ValueError("AWS node cap must be between one and eight")
        now = time.time()
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM aws_node_slots WHERE lease_until<=?", (now,))
            if db.execute("SELECT 1 FROM aws_node_slots WHERE owner=?", (owner,)).fetchone():
                db.execute("UPDATE aws_node_slots SET lease_until=? WHERE owner=?",
                           (now + 1800, owner))
                db.commit()
                return True
            busy = db.execute("SELECT COUNT(*) FROM aws_node_slots").fetchone()[0]
            if busy >= max_nodes:
                db.commit()
                return False
            db.execute("INSERT INTO aws_node_slots(owner,lease_until) VALUES(?,?) "
                       "ON CONFLICT(owner) DO UPDATE SET lease_until=excluded.lease_until",
                       (owner, now + 1800))
            db.commit()
            return True

    def renew_aws_node_slot(self, owner: str) -> bool:
        """Extend an existing live node reservation without acquiring a new slot."""
        now = time.time()
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            updated = db.execute("UPDATE aws_node_slots SET lease_until=? "
                                 "WHERE owner=? AND lease_until>?",
                                 (now + 1800, owner, now)).rowcount
            db.commit()
            return bool(updated)


    def release_aws_node_slot(self, owner: str) -> None:
        with self.store.connect() as db:
            db.execute("DELETE FROM aws_node_slots WHERE owner=?", (owner,))
            db.commit()

    def claim_warm_node_command(self, instance_id: str, owner: str,
                                *, lease_seconds: int = 3600) -> bool:
        if (not re.fullmatch(r"i-[0-9a-f]{17}", instance_id) or not owner or
                not 900 <= lease_seconds <= 3900):
            raise ValueError("Warm command lease identity or duration is invalid.")
        now = time.time()
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM warm_node_command_slots WHERE lease_until<=?", (now,))
            existing = db.execute("SELECT owner FROM warm_node_command_slots WHERE instance_id=?",
                                  (instance_id,)).fetchone()
            if existing and existing["owner"] != owner:
                db.commit()
                return False
            db.execute("INSERT INTO warm_node_command_slots(instance_id,owner,lease_until,updated_at) "
                       "VALUES(?,?,?,?) ON CONFLICT(instance_id) DO UPDATE SET "
                       "lease_until=excluded.lease_until,updated_at=excluded.updated_at",
                       (instance_id, owner[:120], now + lease_seconds, now))
            db.commit()
            return True

    def renew_warm_node_command(self, instance_id: str, owner: str,
                                *, lease_seconds: int = 3600) -> bool:
        now = time.time()
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute("UPDATE warm_node_command_slots SET lease_until=?,updated_at=? "
                                 "WHERE instance_id=? AND owner=? AND lease_until>?",
                                 (now + lease_seconds, now, instance_id, owner, now)).rowcount
            db.commit()
            return bool(changed)

    def release_warm_node_command(self, instance_id: str, owner: str) -> None:
        with self.store.connect() as db:
            db.execute("DELETE FROM warm_node_command_slots WHERE instance_id=? AND owner=?",
                       (instance_id, owner))
            db.commit()


    def claim_next(self, owner: str, *, phase: str = "harness_preparation",
                   lease_seconds: int = 900) -> dict[str, Any] | None:
        """Lease the highest-priority nonterminal case for one resumable queue step."""
        owner, phase = owner.strip()[:120], phase.strip()[:80]
        if not owner or not phase or not 30 <= int(lease_seconds) <= 3600:
            raise ValueError("Queue owner, phase, or lease duration is invalid.")
        now = time.time()
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM validation_leases WHERE lease_until<=?", (now,))
            rows = db.execute(
                "SELECT v.*,c.title,c.document_json,c.vector_json,"
                "a.document_sha256 approval_sha256 FROM validation_cases v "
                "JOIN candidates c ON c.id=v.representative_id "
                "JOIN approval_receipts a ON a.candidate_id=c.id "
                "LEFT JOIN validation_leases l ON l.case_id=v.id "
                "WHERE l.case_id IS NULL AND v.disposition='deferred' "
                "AND c.review_state='approved' AND c.execution_state='ready' "
                "AND v.state IN ('queued','source_bound') "
                "AND v.state NOT IN ('runtime_confirmed','runtime_rejected','runtime_inconclusive') "
                "ORDER BY v.priority DESC,v.id"
            ).fetchall()
            row = next((item for item in rows if item["approval_sha256"] ==
                        hashlib.sha256(item["document_json"].encode("utf-8")).hexdigest()), None)
            if row is None:
                db.commit()
                return None
            db.execute(
                "INSERT INTO validation_leases(case_id,owner,phase,lease_until,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?)",
                (row["id"], owner, phase, now + int(lease_seconds), now, now),
            )
            db.execute(
                "INSERT INTO validation_events(case_id,owner,phase,kind,detail,created_at) "
                "VALUES(?,?,?,?,?,?)",
                (row["id"], owner, phase, "claimed", "priority queue lease acquired", now),
            )
            db.commit()
            return dict(row)


    def claim_trusted_runner(self, owner: str, candidate_ids: tuple[str, ...],
                             *, lease_seconds: int = 3600) -> dict[str, Any] | None:
        """Atomically lease the highest-priority held case with a code-owned runner."""
        if not owner or not candidate_ids or not 30 <= lease_seconds <= 3600:
            raise ValueError("Trusted runner lease parameters are invalid.")
        now = time.time()
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM validation_leases WHERE lease_until<=?", (now,))
            placeholders = ",".join("?" for _ in candidate_ids)
            rows = db.execute(
                "SELECT v.*,c.title,c.document_json,c.vector_json,"
                "a.document_sha256 approval_sha256 FROM validation_cases v "
                "JOIN candidates c ON c.id=v.representative_id "
                "JOIN approval_receipts a ON a.candidate_id=c.id "
                "LEFT JOIN validation_leases l ON l.case_id=v.id "
                "WHERE l.case_id IS NULL AND v.state='harness_required' "
                "AND c.review_state='approved' AND c.execution_state='ready' "
                "AND v.disposition='deferred' AND v.representative_id IN (" + placeholders + ") "
                "ORDER BY v.priority DESC,v.id", candidate_ids,
            ).fetchall()
            row = next((item for item in rows if item["approval_sha256"] ==
                        hashlib.sha256(item["document_json"].encode("utf-8")).hexdigest()), None)
            if row is None:
                db.commit()
                return None
            db.execute(
                "INSERT INTO validation_leases(case_id,owner,phase,lease_until,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?)",
                (row["id"], owner[:120], "candidate_runner", now + lease_seconds, now, now),
            )
            db.execute(
                "INSERT INTO validation_events(case_id,owner,phase,kind,detail,created_at) "
                "VALUES(?,?,?,?,?,?)",
                (row["id"], owner[:120], "candidate_runner", "claimed",
                 "trusted candidate runner lease acquired", now),
            )
            db.commit()
            return dict(row)


    def case_authorized(self, case_id: str) -> bool:
        with self.store.connect() as db:
            row = db.execute(
                "SELECT c.document_json,a.document_sha256 FROM validation_cases v "
                "JOIN candidates c ON c.id=v.representative_id "
                "LEFT JOIN approval_receipts a ON a.candidate_id=c.id "
                "WHERE v.id=? AND c.review_state='approved' AND c.execution_state IN ('ready','claimed')",
                (case_id,),
            ).fetchone()
        return bool(row and row["document_sha256"] ==
                    hashlib.sha256(row["document_json"].encode("utf-8")).hexdigest())


    def queue_event(self, case_id: str, owner: str, *, phase: str,
                    kind: str, detail: str = "") -> None:
        now = time.time()
        with self.store.connect() as db:
            lease = db.execute(
                "SELECT owner FROM validation_leases WHERE case_id=? AND lease_until>?",
                (case_id, now),
            ).fetchone()
            if lease is None or lease["owner"] != owner:
                raise PermissionError("An active matching validation lease is required.")
            db.execute(
                "INSERT INTO validation_events(case_id,owner,phase,kind,detail,created_at) "
                "VALUES(?,?,?,?,?,?)",
                (case_id, owner[:120], phase[:80], kind[:80], detail[:4000], now),
            )
            db.execute(
                "UPDATE validation_leases SET phase=?,updated_at=? WHERE case_id=?",
                (phase[:80], now, case_id),
            )
            db.commit()


    def release_claim(self, case_id: str, owner: str, *, detail: str = "") -> None:
        now = time.time()
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            lease = db.execute(
                "SELECT phase FROM validation_leases WHERE case_id=? AND owner=?",
                (case_id, owner),
            ).fetchone()
            if lease is None:
                raise PermissionError("Matching validation lease was not found.")
            db.execute(
                "INSERT INTO validation_events(case_id,owner,phase,kind,detail,created_at) "
                "VALUES(?,?,?,?,?,?)",
                (case_id, owner, lease["phase"], "released", detail[:4000], now),
            )
            db.execute("DELETE FROM validation_leases WHERE case_id=?", (case_id,))
            db.commit()


    def queue_snapshot(self, *, event_limit: int = 100) -> dict[str, Any]:
        with self.store.connect() as db:
            leases = [dict(row) for row in db.execute(
                "SELECT l.*,v.representative_id,c.title FROM validation_leases l "
                "JOIN validation_cases v ON v.id=l.case_id "
                "JOIN candidates c ON c.id=v.representative_id "
                "WHERE l.lease_until>? ORDER BY l.updated_at DESC", (time.time(),)
            )]
            events = [dict(row) for row in db.execute(
                "SELECT * FROM validation_events ORDER BY id DESC LIMIT ?",
                (max(1, min(int(event_limit), 500)),),
            )]
        return {"active": leases, "events": events, "metrics": self.metrics()}


