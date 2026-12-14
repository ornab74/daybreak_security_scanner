#!/usr/bin/env python3
"""Encrypted, mission-scoped reference catalog for reusable Python workflows.

Catalog entries are reference data. Import and retrieval never execute source;
only code-owned runner registries can authorize execution in a separate step.
LanceDB contains opaque IDs and keyed vectors, never source or metadata.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import hmac
import json
import math
import os
import re
import sqlite3
import stat
import struct
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

from secure_store import DEFAULT_VAULT_DB, SecureStoreError, SecureVault, vault_hmac

SCHEMA = "daybreak.workflow-reference.v1"
PREFIX = "workflow/"
MEDIA_TYPE = "application/vnd.daybreak.workflow+json"
DIMENSIONS = 192
MAX_SOURCE_BYTES = 512 * 1024
TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{1,63}")
SLUG_RE = re.compile(r"[a-z][a-z0-9_-]{0,63}")


def _label(value: str, maximum: int) -> str:
    value = " ".join(str(value).split())
    if not value or len(value) > maximum or any(ord(char) < 32 for char in value):
        raise ValueError("Workflow metadata is empty, too long, or contains control characters.")
    return value


def _contract(value: dict[str, Any] | None) -> dict[str, Any]:
    """Validate a descriptive harness contract; it never grants execution."""
    if value is None:
        return {}
    allowed = {"required_capabilities", "input_parameters", "matched_controls",
               "evidence_schema", "stop_conditions", "max_runtime_minutes",
               "max_compute_usd"}
    if not isinstance(value, dict) or set(value) - allowed:
        raise ValueError("Workflow contract contains unsupported fields.")
    for key in allowed - {"max_runtime_minutes", "max_compute_usd"}:
        if key in value and (not isinstance(value[key], list) or len(value[key]) > 30 or
                             any(not isinstance(item, str) or len(item) > 300 for item in value[key])):
            raise ValueError(f"Workflow contract field {key} must be a bounded string list.")
    for key in ("max_runtime_minutes", "max_compute_usd"):
        if key in value and (isinstance(value[key], bool) or not isinstance(value[key], (int, float)) or
                             not 0 <= value[key] <= (1440 if key == "max_runtime_minutes" else 1000)):
            raise ValueError(f"Workflow contract field {key} is out of range.")
    if len(json.dumps(value)) > 12_000:
        raise ValueError("Workflow contract exceeds 12 KiB.")
    return value


def _tokens(text: str) -> list[str]:
    # Split Python identifiers so a search for VMX can match nested_vmx_state.
    return [part.casefold() for token in TOKEN_RE.findall(text[:100_000])
            for part in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|[0-9]+", token.replace("_", " "))
            if len(part) > 1]


def _vector(text: str) -> list[float]:
    vector = [0.0] * DIMENSIONS
    index_key = vault_hmac(b"workflow-vector-key-v1", b"seed")
    for token in _tokens(text)[:10_000]:
        digest = hmac.new(index_key, token.encode("utf-8"), hashlib.sha256).digest()
        slot = int.from_bytes(digest[:4], "big") % DIMENSIONS
        vector[slot] += -1.0 if digest[4] & 1 else 1.0
    norm = math.sqrt(sum(component * component for component in vector)) or 1.0
    return [component / norm for component in vector]


def _features(record: dict[str, Any]) -> str:
    tree = ast.parse(record["source"])
    identifiers = [node.id for node in ast.walk(tree) if isinstance(node, ast.Name)]
    identifiers += [node.name for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.ClassDef))]
    identifiers += [alias.name for node in ast.walk(tree)
                    if isinstance(node, (ast.Import, ast.ImportFrom)) for alias in node.names]
    return " ".join([record["title"], record["purpose"], record["runtime"],
                     *record["tags"], *identifiers[:5000]])


def _read_regular_python(path: Path) -> str:
    if path.suffix != ".py":
        raise ValueError("Workflow imports require a .py file.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ValueError("Workflow source could not be opened as a regular file.") from exc
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_SOURCE_BYTES:
            raise ValueError("Workflow source must be a regular file of 1 to 512 KiB.")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            source = stream.read(MAX_SOURCE_BYTES + 1)
        if len(source) > MAX_SOURCE_BYTES or b"\x00" in source:
            raise ValueError("Workflow source is too large or contains NUL bytes.")
        text = source.decode("utf-8")
        try:
            ast.parse(text, filename=path.name)
        except SyntaxError as exc:
            raise ValueError("Workflow source has invalid Python syntax.") from exc
        return text
    finally:
        os.close(descriptor)


def _read_contract(path: Path) -> str:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 12_000:
        raise ValueError("Workflow contract must be a regular JSON file under 12 KiB.")
    return path.read_text(encoding="utf-8")


class WorkflowCatalog:
    def __init__(self, vault_path: Path = DEFAULT_VAULT_DB, index_path: Path | None = None):
        self.vault = SecureVault(vault_path)
        self.index_path = Path(index_path) if index_path else Path(vault_path).parent / "workflow-vectors.lancedb"
        self.sqlite_index_path = Path(vault_path).parent / "workflow-vectors.sqlite3"

    def _vector_db(self) -> sqlite3.Connection:
        path = self.sqlite_index_path
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        db = sqlite3.connect(path, timeout=5)
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA journal_mode=DELETE")
        db.execute("PRAGMA secure_delete=ON")
        db.execute("CREATE TABLE IF NOT EXISTS vectors (id TEXT PRIMARY KEY, vector BLOB NOT NULL)")
        os.chmod(path, 0o600)
        return db

    def _records(self, mission: str | None = None) -> list[dict[str, Any]]:
        results = []
        for key in self.vault.list_keys(PREFIX):
            raw = self.vault.get(key)
            if raw is None:
                continue
            try:
                record = json.loads(raw)
            except (UnicodeDecodeError, ValueError) as exc:
                raise SecureStoreError("Encrypted workflow record is malformed.") from exc
            if record.get("schema") != SCHEMA or record.get("id") != key.removeprefix(PREFIX):
                raise SecureStoreError("Encrypted workflow record has invalid provenance.")
            if hashlib.sha256(record["source"].encode("utf-8")).hexdigest() != record["source_sha256"]:
                raise SecureStoreError("Encrypted workflow source hash does not match.")
            if mission is None or record["mission"] == mission:
                results.append(record)
        return results

    @staticmethod
    def _public(record: dict[str, Any]) -> dict[str, Any]:
        return {key: value for key, value in record.items() if key != "source"}

    def import_file(self, path: Path, *, mission: str, title: str, purpose: str,
                    runtime: str, tags: list[str] | None = None,
                    parent_id: str | None = None,
                    contract: dict[str, Any] | None = None) -> dict[str, Any]:
        if not SLUG_RE.fullmatch(mission) or not SLUG_RE.fullmatch(runtime):
            raise ValueError("Mission and runtime must be lowercase slugs.")
        title, purpose = _label(title, 160), _label(purpose, 1000)
        tags = [_label(tag, 60) for tag in (tags or [])]
        if len(tags) > 20:
            raise ValueError("Too many workflow tags.")
        source = _read_regular_python(Path(path))
        source_sha256 = hashlib.sha256(source.encode("utf-8")).hexdigest()
        contract = _contract(contract)
        workflow_sha256 = hashlib.sha256(json.dumps(
            {"source_sha256": source_sha256, "runtime": runtime, "contract": contract},
            sort_keys=True).encode("utf-8")).hexdigest()
        previous = self._records(mission)
        for record in previous:
            if record.get("workflow_sha256") == workflow_sha256 or (
                "workflow_sha256" not in record and record["source_sha256"] == source_sha256
                and record["runtime"] == runtime and not contract
            ):
                return self._public(record)
        if parent_id and not any(record["id"] == parent_id for record in previous):
            raise ValueError("Parent workflow is absent from this mission.")
        workflow_id = uuid.uuid4().hex
        record = {"schema": SCHEMA, "id": workflow_id, "mission": mission,
                  "title": title, "purpose": purpose, "runtime": runtime,
                  "tags": tags, "source_sha256": source_sha256,
                  "workflow_sha256": workflow_sha256, "contract": contract,
                  "parent_id": parent_id, "review_state": "reference_only",
                  "source": source}
        self.vault.put(PREFIX + workflow_id, json.dumps(record, sort_keys=True).encode("utf-8"),
                       media_type=MEDIA_TYPE)
        return self._public(record)

    def list(self, mission: str | None = None) -> list[dict[str, Any]]:
        return [self._public(record) for record in self._records(mission)]

    def get(self, workflow_id: str, *, include_source: bool = False) -> dict[str, Any]:
        if not re.fullmatch(r"[0-9a-f]{32}", workflow_id):
            raise ValueError("Invalid workflow ID.")
        raw = self.vault.get(PREFIX + workflow_id)
        if raw is None:
            raise KeyError(workflow_id)
        record = json.loads(raw)
        if record.get("schema") != SCHEMA or record.get("id") != workflow_id:
            raise SecureStoreError("Encrypted workflow record has invalid provenance.")
        if hashlib.sha256(record["source"].encode("utf-8")).hexdigest() != record["source_sha256"]:
            raise SecureStoreError("Encrypted workflow source hash does not match.")
        return record if include_source else self._public(record)

    def _lance(self, action: str, payload: dict[str, Any], timeout: float = 15) -> dict[str, Any]:
        self.index_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        worker = Path(__file__).with_name("workflow_lance_worker.py")
        try:
            result = subprocess.run([sys.executable, str(worker)],
                                    input=json.dumps({"action": action, "path": str(self.index_path), **payload}),
                                    text=True, capture_output=True, timeout=timeout, check=False,
                                    env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("Workflow vector index timed out.") from exc
        if result.returncode:
            raise RuntimeError((result.stderr or "Workflow vector index failed.")[-500:])
        return json.loads(result.stdout or "{}")

    def rebuild_index(self) -> int:
        rows = [{"id": record["id"], "vector": _vector(_features(record))}
                for record in self._records()]
        with self._vector_db() as db:
            db.execute("DELETE FROM vectors")
            db.executemany("INSERT INTO vectors(id,vector) VALUES(?,?)", [
                (row["id"], struct.pack(f"<{DIMENSIONS}f", *row["vector"])) for row in rows
            ])
        # The exact SQLite vector index is reliable for the expected small
        # catalog. LanceDB is an optional acceleration, never a blocking gate.
        if os.getenv("DAYBREAK_WORKFLOW_LANCE", "0") == "1":
            try:
                self._lance("rebuild", {"rows": rows}, timeout=8)
            except RuntimeError:
                pass
        return len(rows)

    def search(self, query: str, *, mission: str, limit: int = 5) -> list[dict[str, Any]]:
        if not SLUG_RE.fullmatch(mission) or not 1 <= limit <= 50:
            raise ValueError("Invalid mission or result limit.")
        query = _label(query, 2000)
        records = self._records(mission)
        if not records:
            return []
        vector = _vector(query)
        by_id = {record["id"]: record for record in records}
        scores: dict[str, float] = {}
        if self.sqlite_index_path.exists():
            try:
                with self._vector_db() as db:
                    for workflow_id, packed in db.execute("SELECT id,vector FROM vectors"):
                        if workflow_id not in by_id or len(packed) != DIMENSIONS * 4:
                            continue
                        candidate = struct.unpack(f"<{DIMENSIONS}f", packed)
                        scores[workflow_id] = sum(left * right for left, right in zip(vector, candidate))
            except (sqlite3.Error, OSError):
                scores.clear()
        # Complete the mission-filtered ranking locally; no plaintext enters LanceDB.
        for record in records:
            if record["id"] not in scores:
                candidate = _vector(_features(record))
                scores[record["id"]] = sum(left * right for left, right in zip(vector, candidate))
        ranked = sorted(records, key=lambda item: (-scores[item["id"]], item["id"]))[:limit]
        return [{**self._public(record), "similarity": round(scores[record["id"]], 5)}
                for record in ranked]


def main() -> int:
    parser = argparse.ArgumentParser(description="Encrypted reference-only workflow catalog")
    parser.add_argument("--vault", type=Path, default=DEFAULT_VAULT_DB)
    commands = parser.add_subparsers(dest="action", required=True)
    add = commands.add_parser("import")
    add.add_argument("path", type=Path)
    add.add_argument("--mission", required=True)
    add.add_argument("--title", required=True)
    add.add_argument("--purpose", required=True)
    add.add_argument("--runtime", required=True)
    add.add_argument("--tag", action="append", default=[])
    add.add_argument("--parent-id")
    add.add_argument("--contract", type=Path, help="JSON harness contract; stored encrypted")
    listing = commands.add_parser("list")
    listing.add_argument("--mission")
    search = commands.add_parser("search")
    search.add_argument("query")
    search.add_argument("--mission", required=True)
    search.add_argument("--limit", type=int, default=5)
    get = commands.add_parser("get")
    get.add_argument("id")
    get.add_argument("--source", action="store_true", help="print encrypted-at-rest source to this terminal")
    commands.add_parser("rebuild")
    args = parser.parse_args()
    catalog = WorkflowCatalog(args.vault)
    try:
        if args.action == "import":
            contract = json.loads(_read_contract(args.contract)) if args.contract else None
            result = catalog.import_file(args.path, mission=args.mission, title=args.title,
                                         purpose=args.purpose, runtime=args.runtime,
                                         tags=args.tag, parent_id=args.parent_id,
                                         contract=contract)
            try:
                result["indexed_count"] = catalog.rebuild_index()
            except RuntimeError as exc:
                result["index_warning"] = str(exc)
        elif args.action == "list":
            result = catalog.list(args.mission)
        elif args.action == "search":
            result = catalog.search(args.query, mission=args.mission, limit=args.limit)
        elif args.action == "get":
            result = catalog.get(args.id, include_source=args.source)
        else:
            result = {"indexed_count": catalog.rebuild_index()}
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (ValueError, KeyError, SecureStoreError, OSError, RuntimeError) as exc:
        parser.exit(2, f"workflow catalog: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
