"""Cluster POC drafts by likely root cause and plan evidence-first validation."""
from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from poc_fleet import FleetStore, cosine


PATH_RE = re.compile(r"(?:arch|virt|include|tools)/[A-Za-z0-9_./-]+\.[ch]")
FUNC_RE = re.compile(r"\b([a-z][a-z0-9_]{4,})\s*\(")
WORD_RE = re.compile(r"[a-z0-9_]{3,}")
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
"""


def _words(text: str) -> set[str]:
    noise = {"linux", "kvm", "guest", "state", "path", "handling", "operator", "owned"}
    return {word for word in WORD_RE.findall(text.casefold()) if word not in noise}


def _anchor(document: dict[str, Any]) -> str:
    raw = str(document.get("source_anchor", ""))
    paths = PATH_RE.findall(raw)
    if paths:
        return "|".join(sorted(set(paths))[:4])
    terms = sorted(_words(raw))[:12]
    return " ".join(terms)


def _jaccard(left: set[str], right: set[str]) -> float:
    return len(left & right) / max(1, len(left | right))


@dataclass
class ValidationCluster:
    key: str
    representative_id: str
    member_ids: list[str]
    title: str
    priority: float
    anchor: str


def cluster_candidates(rows: list[dict[str, Any]]) -> list[ValidationCluster]:
    prepared = []
    for row in rows:
        document = json.loads(row["document_json"])
        prepared.append({
            "row": row, "document": document, "anchor": _anchor(document),
            "words": _words(str(document.get("mechanism", "")) + " " + str(document.get("observable", ""))),
            "vector": json.loads(row["vector_json"]),
        })
    parent = list(range(len(prepared)))

    def root(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        a, b = root(left), root(right)
        if a != b:
            parent[b] = a

    for left in range(len(prepared)):
        for right in range(left + 1, len(prepared)):
            a, b = prepared[left], prepared[right]
            same_anchor = bool(a["anchor"] and a["anchor"] == b["anchor"])
            word_score = _jaccard(a["words"], b["words"])
            vector_score = cosine(a["vector"], b["vector"])
            if (same_anchor and word_score >= .22) or vector_score >= .86:
                union(left, right)

    groups: dict[int, list[dict[str, Any]]] = {}
    for index, item in enumerate(prepared):
        groups.setdefault(root(index), []).append(item)
    clusters = []
    for members in groups.values():
        def quality(item: dict[str, Any]) -> float:
            doc = item["document"]
            specificity = sum(min(300, len(str(doc.get(key, "")))) for key in (
                "mechanism", "source_anchor", "observable", "negative_control", "stop_condition"
            ))
            target_bonus = 250 if any(term in (str(doc).casefold()) for term in (
                "nested vmx", "vm-entry failure", "vmfail", "vmcs12", "ept"
            )) else 0
            return specificity + target_bonus + 40 * len(members)
        representative = max(members, key=quality)
        ids = sorted(item["row"]["id"] for item in members)
        key_material = representative["anchor"] + "\n" + " ".join(sorted(representative["words"]))
        key = hashlib.sha256(key_material.encode()).hexdigest()[:24]
        clusters.append(ValidationCluster(
            key=key, representative_id=representative["row"]["id"], member_ids=ids,
            title=representative["row"]["title"], priority=quality(representative),
            anchor=representative["anchor"],
        ))
    return sorted(clusters, key=lambda cluster: (-cluster.priority, cluster.key))


class ValidationPlanner:
    def __init__(self, store: FleetStore):
        self.store = store
        with self.store.connect() as db:
            db.executescript(VALIDATION_SCHEMA)

    def plan(self) -> dict[str, Any]:
        with self.store.connect() as db:
            rows = [dict(row) for row in db.execute(
                "SELECT * FROM candidates WHERE review_state='approved' ORDER BY created_at"
            )]
        clusters = cluster_candidates(rows)
        now = time.time()
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            for cluster in clusters:
                case_id = "val-" + cluster.key
                db.execute(
                    "INSERT INTO validation_cases(id,cluster_key,representative_id,member_ids_json,member_count,"
                    "priority,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(cluster_key) DO UPDATE SET representative_id=excluded.representative_id,"
                    "member_ids_json=excluded.member_ids_json,member_count=excluded.member_count,"
                    "priority=excluded.priority,updated_at=excluded.updated_at",
                    (case_id, cluster.key, cluster.representative_id, json.dumps(cluster.member_ids),
                     len(cluster.member_ids), cluster.priority, now, now),
                )
            db.commit()
        return self.metrics()

    def metrics(self) -> dict[str, Any]:
        with self.store.connect() as db:
            candidates = db.execute("SELECT COUNT(*) FROM candidates WHERE review_state='approved'").fetchone()[0]
            cases = db.execute("SELECT COUNT(*) FROM validation_cases").fetchone()[0]
            confirmed = db.execute(
                "SELECT COUNT(*) FROM validation_cases WHERE disposition='reportable'"
            ).fetchone()[0]
            executed = db.execute(
                "SELECT COUNT(*) FROM validation_cases WHERE state LIKE 'runtime_%'"
            ).fetchone()[0]
            invalid = db.execute(
                "SELECT COUNT(*) FROM validation_cases WHERE state='runtime_rejected' "
                "AND disposition IN ('suppressed','not_applicable')"
            ).fetchone()[0]
            blocked = db.execute(
                "SELECT COUNT(*) FROM validation_cases WHERE state='runtime_inconclusive'"
            ).fetchone()[0]
            token_cost = db.execute("SELECT COALESCE(SUM(token_cost_usd),0) FROM validation_cases").fetchone()[0]
            states = {row["state"]: row["count"] for row in db.execute(
                "SELECT state,COUNT(*) count FROM validation_cases GROUP BY state"
            )}
        return {
            "approved_candidates": int(candidates), "root_cause_clusters": int(cases),
            "hypothesis_overlap_rate": round(1 - cases / max(1, candidates), 4),
            "confirmed_vulnerabilities": int(confirmed),
            "executed_cases": int(executed),
            "decisive_cases": int(confirmed + invalid),
            "invalid_candidates": int(invalid),
            "blocked_candidates": int(blocked),
            "in_progress_cases": int(max(0, cases - confirmed - invalid - blocked)),
            "validation_rate": round(confirmed / max(1, cases), 4),
            "token_cost_usd": round(float(token_cost), 6),
            "token_cost_per_confirmed": None if not confirmed else round(float(token_cost) / confirmed, 6),
            "states": states,
        }

    def record_runtime(
        self, case_id: str, *, state: str, disposition: str,
        method: str, evidence: dict[str, Any], token_cost_usd: float = 0,
    ) -> None:
        allowed_states = {
            "runtime_exploratory", "runtime_confirmed", "runtime_rejected", "runtime_inconclusive",
        }
        allowed_dispositions = {"deferred", "reportable", "suppressed", "not_applicable"}
        if state not in allowed_states or disposition not in allowed_dispositions:
            raise ValueError("Unsupported runtime validation result.")
        with self.store.connect() as db:
            changed = db.execute(
                "UPDATE validation_cases SET state=?,disposition=?,method=?,evidence_json=?,"
                "token_cost_usd=token_cost_usd+?,updated_at=? WHERE id=?",
                (state, disposition, method, json.dumps(evidence, sort_keys=True),
                 max(0.0, float(token_cost_usd)), time.time(), case_id),
            ).rowcount
            if changed != 1:
                raise KeyError(case_id)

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
            row = db.execute(
                "SELECT v.*,c.title,c.document_json FROM validation_cases v "
                "JOIN candidates c ON c.id=v.representative_id "
                "LEFT JOIN validation_leases l ON l.case_id=v.id "
                "WHERE l.case_id IS NULL AND v.disposition='deferred' "
                "AND v.state NOT IN ('runtime_confirmed','runtime_rejected','runtime_inconclusive') "
                "ORDER BY v.priority DESC,v.id LIMIT 1"
            ).fetchone()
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

    def top_cases(self, limit: int = 20) -> list[dict[str, Any]]:
        with self.store.connect() as db:
            return [dict(row) for row in db.execute(
                "SELECT v.*,c.title,c.document_json FROM validation_cases v "
                "JOIN candidates c ON c.id=v.representative_id "
                "ORDER BY v.priority DESC LIMIT ?", (max(1, min(limit, 200)),)
            )]

    def bind_source(self, root: Path, limit: int = 20) -> dict[str, int]:
        """Bind queued representatives to original source; never claims vulnerability."""
        root = Path(root).resolve()
        if not (root / ".git").exists():
            raise ValueError("Validation source must be a Git worktree.")
        revision = __import__("subprocess").check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"], text=True, timeout=10
        ).strip()
        cases = self.top_cases(limit)
        bound = deferred = 0
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            for case in cases:
                document = json.loads(case["document_json"])
                anchor = str(document.get("source_anchor", ""))
                paths = sorted(set(PATH_RE.findall(anchor)))[:12]
                functions = sorted(set(FUNC_RE.findall(anchor)))[:20]
                existing, hits = [], {}
                for relative in paths:
                    path = (root / relative).resolve()
                    if root not in path.parents or not path.is_file():
                        continue
                    existing.append(relative)
                    text = path.read_text(encoding="utf-8", errors="replace")[:12_000_000]
                    hits[relative] = [name for name in functions if re.search(r"\b" + re.escape(name) + r"\s*\(", text)]
                supported = bool(existing) and (not functions or any(hits.values()))
                state = "source_bound" if supported else "deferred_missing_source_anchor"
                evidence = {
                    "method": "bounded static source-anchor binding",
                    "source_root": str(root), "revision": revision,
                    "claimed_paths": paths, "existing_paths": existing,
                    "claimed_functions": functions, "function_hits": hits,
                    "proves": "claimed source location exists" if supported else "source claim is not yet bound",
                    "does_not_prove": "reachability, broken control, impact, or vulnerability",
                }
                db.execute(
                    "UPDATE validation_cases SET state=?,method=?,evidence_json=?,updated_at=? WHERE id=?",
                    (state, "static-source-binding", json.dumps(evidence), time.time(), case["id"]),
                )
                bound += int(supported); deferred += int(not supported)
            db.commit()
        return {"examined": len(cases), "source_bound": bound, "deferred": deferred}

    def chainable_cases(self) -> list[dict[str, Any]]:
        """Only validated, reportable primitives may enter chain analysis."""
        with self.store.connect() as db:
            return [dict(row) for row in db.execute(
                "SELECT * FROM validation_cases WHERE disposition='reportable' "
                "AND state='runtime_confirmed' ORDER BY priority DESC"
            )]


ORCHESTRA_VALIDATION_PROMPT = """You are operating Daybreak's authorized KVM validation queue.
Cluster drafts by the closest shared root control before proposing tests. Treat multiple triggers for one broken
control as instances, not separate confirmed vulnerabilities. Advance one representative per cluster through:
source anchor -> attacker-controlled input -> closest control -> sensitive transition -> matched negative control ->
bounded observable -> stop condition. Record reportable, suppressed, not_applicable, or deferred. Never call a
theory confirmed from model agreement, a crash alone, or a separate reimplementation. Prefer the next experiment
that changes disposition. Never run AWS or a PoC without the candidate's approval and the independent lab gates.
Report candidate count, root-cause cluster count, validation rate, overlap rate, token cost, and cost per confirmed
vulnerability. Preserve distinct independently triggerable instances under their shared cluster."""
