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
                "WHERE l.case_id IS NULL AND v.state IN ('harness_required','harness_review_required','harness_reviewed') "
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

    def claim_reviewed_runner(self, owner: str, case_ids: tuple[str, ...],
                              *, lease_seconds: int = 3600) -> dict[str, Any] | None:
        """Lease one independently admitted case; admission is checked again at run time."""
        owner = owner.strip()[:120]
        if not owner or not case_ids or len(case_ids) > 200 or not 900 <= lease_seconds <= 3600:
            raise ValueError("Reviewed runner lease parameters are invalid.")
        now = time.time()
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM validation_leases WHERE lease_until<=?", (now,))
            placeholders = ",".join("?" for _ in case_ids)
            rows = db.execute(
                "SELECT v.*,c.title,c.document_json,a.document_sha256 approval_sha256 "
                "FROM validation_cases v JOIN candidates c ON c.id=v.representative_id "
                "JOIN approval_receipts a ON a.candidate_id=c.id "
                "LEFT JOIN validation_leases l ON l.case_id=v.id "
                "WHERE l.case_id IS NULL AND v.state='harness_reviewed' "
                "AND v.disposition='deferred' AND c.review_state='approved' "
                "AND c.execution_state='ready' AND v.id IN (" + placeholders + ") "
                "ORDER BY v.priority DESC,v.id", case_ids,
            ).fetchall()
            row = next((item for item in rows if item["approval_sha256"] ==
                        hashlib.sha256(item["document_json"].encode()).hexdigest()), None)
            if row is None:
                db.commit()
                return None
            db.execute("INSERT INTO validation_leases(case_id,owner,phase,lease_until,created_at,updated_at) "
                       "VALUES(?,?,?,?,?,?)",
                       (row["id"], owner, "reviewed_runner", now + lease_seconds, now, now))
            db.execute("INSERT INTO validation_events(case_id,owner,phase,kind,detail,created_at) "
                       "VALUES(?,?,?,?,?,?)",
                       (row["id"], owner, "reviewed_runner", "claimed",
                        "hash-bound reviewed harness assigned to bounded warm-node runner", now))
            db.commit()
            return dict(row)

    def finish_reviewed_runner(self, case_id: str, owner: str, *, result: dict[str, Any]) -> None:
        """Save receipt references without inferring a valid or invalid POC verdict."""
        state = str(result.get("state") or "")
        if state not in {"evidence_collected", "evidence_incomplete", "admission_revoked",
                         "runner_template_required"}:
            raise ValueError("Reviewed runner result is unsupported.")
        record = {key: result.get(key) for key in
                  ("state", "reason", "receipt", "instance_id", "build_receipt", "round_receipts")}
        if len(json.dumps(record, sort_keys=True)) > 3000:
            raise ValueError("Reviewed runner result is too large.")
        now = time.time()
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT v.evidence_json,v.state,l.phase FROM validation_cases v "
                "JOIN validation_leases l ON l.case_id=v.id WHERE v.id=? AND l.owner=? "
                "AND l.lease_until>?", (case_id, owner[:120], now)).fetchone()
            if row is None or row["state"] != "harness_reviewed" or row["phase"] != "reviewed_runner":
                db.rollback()
                raise PermissionError("Current matching reviewed runner lease is required.")
            evidence = json.loads(row["evidence_json"] or "{}")
            if not isinstance(evidence, dict):
                db.rollback()
                raise ValueError("Case evidence is malformed.")
            evidence["reviewed_run"] = record
            # Complete command receipts are observations, not a candidate-specific oracle.
            # The case remains inconclusive until the exact trigger and controls are adjudicated.
            next_state = "runtime_inconclusive"
            db.execute("UPDATE validation_cases SET state=?,method=?,evidence_json=?,updated_at=? "
                       "WHERE id=? AND state='harness_reviewed'",
                       (next_state, "bounded reviewed-harness evidence collection",
                        json.dumps(evidence, sort_keys=True), now, case_id))
            db.execute("INSERT INTO validation_events(case_id,owner,phase,kind,detail,created_at) "
                       "VALUES(?,?,?,?,?,?)",
                       (case_id, owner[:120], "reviewed_runner", state,
                        str(record.get("reason") or "")[:1000], now))
            db.execute("DELETE FROM validation_leases WHERE case_id=? AND owner=?", (case_id, owner[:120]))
            db.commit()

    def claim_harness_author(self, owner: str, *, lease_seconds: int = 3600) -> dict[str, Any] | None:
        """Assign an initial author or at most four review-directed revisions."""
        if not owner or not 900 <= lease_seconds <= 3600:
            raise ValueError("Harness author lease parameters are invalid.")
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
                "WHERE l.case_id IS NULL AND v.state IN ('harness_required','harness_blocked') "
                "AND v.disposition='deferred' AND c.review_state='approved' "
                "AND c.execution_state='ready' ORDER BY v.priority DESC,v.id"
            ).fetchall()
            row = None
            revision_attempt = 0
            gate = ""
            for item in rows:
                if item["approval_sha256"] != hashlib.sha256(item["document_json"].encode("utf-8")).hexdigest():
                    continue
                try:
                    evidence = json.loads(item["evidence_json"] or "{}")
                    if not isinstance(evidence, dict):
                        continue
                    count = evidence.get("revision_attempts", 0)
                    review = evidence.get("harness_review") or {}
                    if type(count) is not int or count < 0 or count > 4:
                        continue
                    if item["state"] == "harness_blocked":
                        author = evidence.get("author_report") or {}
                        reviewed_gate = (review.get("result") == "harness_blocked" and
                                         str(review.get("remaining_gate") or
                                             (review.get("review") or {}).get("remaining_gate") or "").strip())
                        author_gate = (not review and isinstance(author, dict) and
                                       author.get("status") in {"blocked", "failed"} and
                                       str(author.get("remaining_gate") or "").strip())
                        gate = str(reviewed_gate or author_gate or "")
                        if count >= 4 or not gate:
                            continue
                        revision_attempt = count + 1
                    else:
                        if count != 0:
                            continue
                        revision_attempt = count
                except (TypeError, ValueError, AttributeError):
                    continue
                row = item
                break
            if row is None:
                db.commit()
                return None
            if row["state"] == "harness_blocked":
                evidence["revision_attempts"] = revision_attempt
                db.execute("UPDATE validation_cases SET evidence_json=?,updated_at=? WHERE id=? "
                           "AND state='harness_blocked'",
                           (json.dumps(evidence, sort_keys=True), now, row["id"]))
            db.execute("INSERT INTO validation_leases(case_id,owner,phase,lease_until,created_at,updated_at) "
                       "VALUES(?,?,?,?,?,?)",
                       (row["id"], owner[:120], "harness_authoring", now + lease_seconds, now, now))
            db.execute("INSERT INTO validation_events(case_id,owner,phase,kind,detail,created_at) "
                       "VALUES(?,?,?,?,?,?)",
                       (row["id"], owner[:120], "harness_authoring", "claimed",
                        ("approved POC assigned to dedicated harness author agent" if not revision_attempt else
                         f"gate-directed harness revision {revision_attempt}/4 assigned; "
                         f"remaining gate: {gate[:500]}"), now))
            db.commit()
            claimed = dict(row)
            if row["state"] == "harness_blocked":
                claimed["evidence_json"] = json.dumps(evidence, sort_keys=True)
            return claimed

    def claim_harness_build(self, owner: str, *, lease_seconds: int = 1200) -> dict[str, Any] | None:
        """Lease a vault-backed artifact for a build retry without another author turn."""
        if not owner or not 900 <= lease_seconds <= 3600:
            raise ValueError("Harness build lease parameters are invalid.")
        now = time.time()
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM validation_leases WHERE lease_until<=?", (now,))
            rows = db.execute(
                "SELECT v.*,c.title,c.document_json,a.document_sha256 approval_sha256 "
                "FROM validation_cases v JOIN candidates c ON c.id=v.representative_id "
                "JOIN approval_receipts a ON a.candidate_id=c.id "
                "LEFT JOIN validation_leases l ON l.case_id=v.id "
                "WHERE l.case_id IS NULL AND v.state='harness_build_required' "
                "AND v.disposition='deferred' AND c.review_state='approved' "
                "AND c.execution_state='ready' ORDER BY v.priority DESC,v.id"
            ).fetchall()
            row = None
            attempts = 0
            for item in rows:
                if item["approval_sha256"] != hashlib.sha256(item["document_json"].encode()).hexdigest():
                    continue
                try:
                    evidence = json.loads(item["evidence_json"] or "{}")
                    if not isinstance(evidence, dict):
                        continue
                    report = evidence.get("author_report") or {}
                    if (not isinstance(report, dict) or
                            not report.get("artifact_id") or
                            not report.get("artifact_sha256") or
                            not report.get("artifact_path")):
                        continue
                    attempts = evidence.get("build_attempts", 0)
                    if type(attempts) is not int or not 0 <= attempts <= 3:
                        continue
                    if attempts >= 3:
                        report["remaining_gate"] = (
                            "AWS build invocation limit 3/3 exhausted; inspect managed receipts.")
                        evidence["author_report"] = report
                        db.execute("UPDATE validation_cases SET state='harness_build_blocked',"
                                   "evidence_json=?,updated_at=? "
                                   "WHERE id=? AND state='harness_build_required'",
                                   (json.dumps(evidence, sort_keys=True), now, item["id"]))
                        db.execute("INSERT INTO validation_events(case_id,owner,phase,kind,detail,created_at) "
                                   "VALUES(?,?,?,?,?,?)",
                                   (item["id"], owner[:120], "harness_build", "retry_exhausted",
                                    "build retry limit 3/3 exhausted; exact artifact and receipts retained", now))
                        continue
                except (TypeError, ValueError, AttributeError):
                    continue
                row = item
                break
            if row is None:
                db.commit()
                return None
            db.execute("INSERT INTO validation_leases(case_id,owner,phase,lease_until,created_at,updated_at) "
                       "VALUES(?,?,?,?,?,?)",
                       (row["id"], owner[:120], "harness_build", now + lease_seconds, now, now))
            db.execute("INSERT INTO validation_events(case_id,owner,phase,kind,detail,created_at) "
                       "VALUES(?,?,?,?,?,?)",
                       (row["id"], owner[:120], "harness_build", "claimed",
                        f"vault-backed harness build lease; {attempts}/3 actual invocations", now))
            db.commit()
            return dict(row)

    def record_harness_build_invocation(self, case_id: str, owner: str) -> int:
        """Count an actual build launch only after a fresh warm reservation is selected."""
        now = time.time()
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT v.evidence_json,v.state,l.phase,l.lease_until FROM validation_cases v "
                "JOIN validation_leases l ON l.case_id=v.id "
                "WHERE v.id=? AND l.owner=?", (case_id, owner[:120]),
            ).fetchone()
            if (row is None or row["state"] != "harness_build_required" or
                    row["phase"] != "harness_build" or row["lease_until"] <= now):
                db.rollback()
                raise PermissionError("A current harness build lease is required.")
            evidence = json.loads(row["evidence_json"] or "{}")
            if not isinstance(evidence, dict):
                db.rollback()
                raise ValueError("Harness build evidence is malformed.")
            attempts = evidence.get("build_attempts", 0)
            if type(attempts) is not int or not 0 <= attempts < 3:
                db.rollback()
                raise ValueError("Harness build invocation cap exhausted or malformed.")
            evidence["build_attempts"] = attempts + 1
            db.execute("UPDATE validation_cases SET evidence_json=?,updated_at=? WHERE id=?",
                       (json.dumps(evidence, sort_keys=True), now, case_id))
            db.execute("INSERT INTO validation_events(case_id,owner,phase,kind,detail,created_at) "
                       "VALUES(?,?,?,?,?,?)",
                       (case_id, owner[:120], "harness_build", "invoked",
                        f"actual bounded AWS build invocation {attempts + 1}/3", now))
            db.commit()
            return attempts + 1

    def claim_harness_review(self, owner: str, *, lease_seconds: int = 1800) -> dict[str, Any] | None:
        """Lease one authored case for independent, non-executing review."""
        owner = owner.strip()[:120]
        if not owner or not 60 <= lease_seconds <= 3600:
            raise ValueError("Harness review lease parameters are invalid.")
        now = time.time()
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM validation_leases WHERE lease_until<=?", (now,))
            row = db.execute(
                "SELECT v.*,c.title,c.document_json,c.review_state,c.execution_state,"
                "a.document_sha256 approval_sha256 FROM validation_cases v "
                "JOIN candidates c ON c.id=v.representative_id "
                "LEFT JOIN approval_receipts a ON a.candidate_id=c.id "
                "LEFT JOIN validation_leases l ON l.case_id=v.id "
                "WHERE l.case_id IS NULL AND v.state='harness_review_required' "
                "AND v.disposition='deferred' ORDER BY v.priority DESC,v.id LIMIT 1"
            ).fetchone()
            if row is None:
                db.commit()
                return None
            db.execute("INSERT INTO validation_leases(case_id,owner,phase,lease_until,created_at,updated_at) "
                       "VALUES(?,?,?,?,?,?)",
                       (row["id"], owner[:120], "harness_review", now + lease_seconds, now, now))
            db.execute("INSERT INTO validation_events(case_id,owner,phase,kind,detail,created_at) "
                       "VALUES(?,?,?,?,?,?)",
                       (row["id"], owner[:120], "harness_review", "claimed",
                        "authored POC assigned to independent harness review", now))
            db.commit()
            return dict(row)

    def finish_harness_review(self, case_id: str, owner: str, *, reviewed: bool,
                              report: dict[str, Any]) -> None:
        """Record review only; never registers a runner or changes a POC verdict."""
        if not isinstance(report, dict) or len(json.dumps(report, sort_keys=True)) > 12_000:
            raise ValueError("Harness review report is invalid or too large.")
        if reviewed:
            decision = report.get("review")
            artifact = report.get("artifact")
            required = ("trigger_complete", "controls_complete", "oracle_complete",
                        "stop_conditions_complete", "source_supported")
            if (not isinstance(decision, dict) or decision.get("status") != "reviewed" or
                    any(decision.get(key) is not True for key in required) or
                    decision.get("remaining_gate") or not isinstance(artifact, dict) or
                    not artifact.get("build_receipt")):
                raise ValueError("Reviewed harness lacks the complete independent review and build binding.")
        now = time.time()
        state = "harness_reviewed" if reviewed else "harness_blocked"
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT v.evidence_json,v.state,l.phase FROM validation_cases v "
                "JOIN validation_leases l ON l.case_id=v.id "
                "WHERE v.id=? AND l.owner=? AND l.lease_until>?",
                (case_id, owner[:120], now),
            ).fetchone()
            if row is None or row["state"] != "harness_review_required" or row["phase"] != "harness_review":
                db.rollback()
                raise PermissionError("A current matching harness review lease is required.")
            evidence = json.loads(row["evidence_json"] or "{}")
            if not isinstance(evidence, dict):
                db.rollback()
                raise ValueError("Case evidence is malformed.")
            review_entry = {**report, "reviewed_at": now, "result": state}
            history = evidence.get("harness_review_history") or []
            if not isinstance(history, list) or len(history) > 4:
                db.rollback()
                raise ValueError("Harness review history is malformed or unbounded.")
            if not history and isinstance(evidence.get("harness_review"), dict):
                history.append(evidence["harness_review"])
            if len(history) > 4:
                db.rollback()
                raise ValueError("Harness review history is malformed or unbounded.")
            history.append(review_entry)
            evidence["harness_review_history"] = history
            evidence["harness_review"] = review_entry
            db.execute("UPDATE validation_cases SET state=?,method=?,evidence_json=?,updated_at=? "
                       "WHERE id=? AND state='harness_review_required'",
                       (state, "independent encrypted-harness review",
                        json.dumps(evidence, sort_keys=True), now, case_id))
            attempts = evidence.get("revision_attempts", 0)
            limit = (f"revision limit exhausted {attempts}/4" if attempts >= 4 else
                     f"revision {attempts}/4; {4 - attempts} remaining")
            gate = str(report.get("remaining_gate") or report.get("summary") or state)
            db.execute("INSERT INTO validation_events(case_id,owner,phase,kind,detail,created_at) "
                       "VALUES(?,?,?,?,?,?)",
                       (case_id, owner[:120], "harness_review", state,
                        f"{limit}; remaining gate: {gate}"[:1000], now))
            db.execute("DELETE FROM validation_leases WHERE case_id=? AND owner=?", (case_id, owner[:120]))
            db.commit()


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
            blocked_rows = db.execute(
                "SELECT id,state,evidence_json FROM validation_cases "
                "WHERE state IN ('harness_blocked','harness_build_required','harness_build_blocked') "
                "ORDER BY priority DESC,id LIMIT 8"
            ).fetchall()
        harness_gates = []
        for row in blocked_rows:
            try:
                evidence = json.loads(row["evidence_json"] or "{}")
                if not isinstance(evidence, dict):
                    continue
                report = (evidence.get("harness_review") or evidence.get("author_report")
                          if row["state"] == "harness_blocked" else
                          evidence.get("author_report")) or {}
                gate = str(report.get("remaining_gate") or
                           (report.get("review") or {}).get("remaining_gate") or "")[:500]
                attempts = evidence.get("revision_attempts", 0)
                if type(attempts) is not int:
                    attempts = 0
                harness_gates.append({"case_id": row["id"], "state": row["state"],
                                      "remaining_gate": gate,
                                      "revision_attempts": attempts,
                                      "revisions_remaining": max(0, 4 - attempts)})
            except (TypeError, ValueError, AttributeError):
                continue
        return {"active": leases, "events": events, "metrics": self.metrics(),
                "harness_gates": harness_gates}


