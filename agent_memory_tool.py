#!/usr/bin/env python3
"""Read-only on-demand retrieval from Daybreak's local candidate vector index.

The output contains bounded case metadata only. It cannot read vault artifacts,
change the fleet database, authorize execution, or assign a POC verdict.
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sqlite3
from pathlib import Path
from typing import Any

from platformdirs import user_data_dir

from poc_fleet import cosine
from poc_validation import classify_harness_family
from fleet_encryption import open_fleet_connection


DEFAULT_DB = Path(user_data_dir("DaybreakSecurityScanner", "Local")) / "poc-fleet.sqlite3"
CANDIDATE_ID = re.compile(r"poc-[0-9a-f]{16}\Z")


def _vector(value: Any) -> list[float]:
    parsed = json.loads(value)
    if (not isinstance(parsed, list) or not 1 <= len(parsed) <= 512 or
            any(type(number) not in (int, float) or not math.isfinite(float(number)) or
                abs(number) > 1e6 for number in parsed)):
        raise ValueError("Candidate vector is malformed.")
    return [float(number) for number in parsed]


def query_memory(candidate_id: str, db_path: Path = DEFAULT_DB, *,
                 limit: int = 8) -> dict[str, Any]:
    """Match the planner's family-centroid ranking using a SQLite read-only URI."""
    if not CANDIDATE_ID.fullmatch(candidate_id):
        raise ValueError("Expected a candidate ID of the form poc- plus 16 hex digits.")
    if type(limit) is not int or not 1 <= limit <= 20:
        raise ValueError("Memory result limit must be 1 through 20.")
    db_path = Path(db_path)
    if db_path.is_symlink() or not db_path.is_file():
        raise FileNotFoundError("Local fleet database is unavailable.")
    with open_fleet_connection(db_path, read_only=True) as db:
        rows = [dict(row) for row in db.execute(
            "SELECT v.id case_id,v.representative_id candidate_id,v.state,v.priority,"
            "c.title,c.document_json,c.vector_json FROM validation_cases v "
            "JOIN candidates c ON c.id=v.representative_id "
            "ORDER BY v.priority DESC LIMIT 200")]
    selected = next((row for row in rows if row["candidate_id"] == candidate_id), None)
    if selected is None:
        raise LookupError("Candidate is not in the current local validation index.")
    family_key, _label = classify_harness_family(selected["title"], selected["document_json"])
    family = [row for row in rows if classify_harness_family(
        row["title"], row["document_json"])[0] == family_key]
    vectors = [_vector(row["vector_json"]) for row in family]
    if len({len(vector) for vector in vectors}) != 1:
        raise ValueError("Candidate vector dimensions are inconsistent.")
    centroid = [sum(values) / len(vectors) for values in zip(*vectors)]
    ranked = sorted(((cosine(vector, centroid), row) for vector, row in zip(vectors, family)),
                    key=lambda item: (-item[0], item[1]["case_id"]))[:limit]
    return {"schema": "daybreak.agent-vector-memory.v1", "candidate_id": candidate_id,
            "family_key": family_key, "matches": [
                {"case_id": row["case_id"], "candidate_id": row["candidate_id"],
                 "title": str(row["title"])[:200], "similarity": round(score, 4),
                 "state": row["state"]}
                for score, row in ranked]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-id", required=True)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--limit", type=int, default=8)
    args = parser.parse_args()
    try:
        result = query_memory(args.candidate_id, args.db, limit=args.limit)
    except (ValueError, LookupError, FileNotFoundError, sqlite3.Error) as exc:
        parser.exit(2, f"Memory query unavailable: {exc}\n")
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
