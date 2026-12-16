"""Transparent AES-GCM vault references for private fleet text fields.

The fleet SQLite file remains a relational index. Candidate prose, model
stream fragments, and validation evidence are stored as authenticated values
in the separate local vault. The first opening of a legacy fleet database
creates an encrypted, chunked recovery snapshot before replacing plaintext
fields with opaque references and vacuuming the old SQLite pages.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any, Iterable

from poc_artifact_store import PocArtifactStore
from secure_store import SecureStoreError, SecureVault


NAMESPACE = "fleet-sensitive-records"
TARGET_VERSION = 2
SENSITIVE_COLUMNS = {
    "campaigns": ("config_json", "stop_reason"),
    "jobs": ("error",),
    "candidates": ("title", "document_json", "vector_json"),
    "duplicates": ("document_json",),
    "stream_events": ("delta",),
    "validation_cases": ("method", "evidence_json"),
    "validation_events": ("detail",),
    "harness_family_preflights": ("receipt_path", "details_json"),
    "harness_template_tasks": ("label", "spec_json"),
    "mission_harness_families": ("label", "keywords_json", "vector_json"),
    "swarm_focus_sessions": ("decision_json", "packet_json", "resume_json"),
}
_ROW_REF = re.compile(r"vault1:([0-9a-f]{32}):([0-9a-f]{64})\Z")
_BUNDLE_REF = re.compile(r"vaultbundle1:([0-9a-f]{32}):([0-9a-f]{64}):([0-9]+)\Z")
_INSERT = re.compile(
    r"^\s*INSERT(?:\s+OR\s+[A-Z]+)?\s+INTO\s+([A-Z_][A-Z_0-9]*)\s*\(([^)]*)\)\s*VALUES\s*\(",
    re.I | re.S,
)
_UPDATE = re.compile(r"^\s*UPDATE\s+([A-Z_][A-Z_0-9]*)\s+SET\s+(.+?)\s+WHERE\b", re.I | re.S)


class FleetRow:
    """Expose authenticated values with the same indexed/mapping API as Row."""

    def __init__(self, raw: sqlite3.Row, resolve):
        self._raw = raw
        self._resolve = resolve

    def __getitem__(self, key):
        if isinstance(key, slice):
            return tuple(self[index] for index in range(*key.indices(len(self))))
        value = self._raw[key]
        return self._resolve(value) if isinstance(value, str) else value

    def __iter__(self):
        return (self[index] for index in range(len(self)))

    def __len__(self):
        return len(self._raw)

    def keys(self):
        return self._raw.keys()


class FleetConnection(sqlite3.Connection):
    """Seal every bound value written to a sensitive fleet column."""

    def configure_private_fields(self, private_fields: "FleetFieldVault") -> None:
        self.private_fields = private_fields
        self.row_factory = lambda cursor, values: FleetRow(
            sqlite3.Row(cursor, values), self.private_fields.resolve)

    def _protected_parameters(self, sql: str, parameters: Any) -> Any:
        if not isinstance(sql, str):
            raise TypeError("Fleet SQL must be a string.")
        statement = sql.strip()
        insert = _INSERT.match(statement)
        update = _UPDATE.match(statement)
        fields: dict[int, str] = {}
        if insert:
            table = insert.group(1).lower()
            columns = [part.strip().strip('"`[]').lower() for part in insert.group(2).split(",")]
            sensitive = set(SENSITIVE_COLUMNS.get(table, ()))
            fields = {index: name for index, name in enumerate(columns) if name in sensitive}
        elif update:
            table = update.group(1).lower()
            sensitive = set(SENSITIVE_COLUMNS.get(table, ()))
            position = 0
            for assignment in update.group(2).split(","):
                left, sep, right = assignment.partition("=")
                name = left.strip().strip('"`[]').lower()
                if name in sensitive:
                    if not sep or right.strip() != "?":
                        raise SecureStoreError("Sensitive fleet update must use a bound value.")
                    fields[position] = name
                position += assignment.count("?")
        elif re.match(r"^\s*(?:INSERT|UPDATE|REPLACE)\b", statement, re.I):
            if any(re.search(r"\b" + re.escape(name) + r"\b", statement, re.I)
                   for names in SENSITIVE_COLUMNS.values() for name in names):
                raise SecureStoreError("Unsupported sensitive fleet write shape.")
        if not fields:
            return parameters
        if not isinstance(parameters, (list, tuple)):
            raise SecureStoreError("Sensitive fleet writes require positional parameters.")
        result = list(parameters)
        for index in fields:
            if index >= len(result) or not isinstance(result[index], str):
                raise SecureStoreError("Sensitive fleet value must be bound text.")
            result[index] = self.private_fields.seal(result[index])
        return tuple(result)

    def execute(self, sql: str, parameters: Any = (), /):
        return super().execute(sql, self._protected_parameters(sql, parameters))

    def executemany(self, sql: str, parameters: Iterable[Any], /):
        return super().executemany(sql, (
            self._protected_parameters(sql, row) for row in parameters))


class FleetFieldVault:
    def __init__(self, vault_path: Path, *, namespace: str = NAMESPACE,
                 key_prefix: str = "fleet-fields"):
        if Path(vault_path).is_symlink():
            raise SecureStoreError("The local fleet vault cannot be a symbolic link.")
        self.vault = SecureVault(vault_path)
        self.artifacts = PocArtifactStore(vault_path)
        self.namespace = namespace
        self.key_prefix = key_prefix
        self._bundles: dict[str, dict[str, str]] = {}
        self._writer = None
        self._resolved: dict[str, str] = {}

    def __del__(self):
        writer = getattr(self, "_writer", None)
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass

    def seal(self, value: str) -> str:
        data = value.encode("utf-8")
        digest = hashlib.sha256(data).hexdigest()
        if len(data) <= 10 * 1024 * 1024:
            identifier = uuid.uuid4().hex
            if self._writer is None:
                self._writer = self.vault.open_row_writer()
            self._writer.put(f"{self.key_prefix}/{identifier}", data or b"\x00",
                             media_type="text/plain; charset=utf-8")
            return f"vault1:{identifier}:{digest}"
        stored = self.artifacts.put(self.namespace, "field.json",
                                    json.dumps({"0": value}).encode("utf-8"),
                                    media_type="application/json")
        return f"vaultbundle1:{stored['artifact_id']}:{stored['sha256']}:0"

    def resolve(self, value: str) -> str:
        if value in self._resolved:
            return self._resolved[value]
        match = _ROW_REF.fullmatch(value)
        if match:
            identifier, digest = match.groups()
            raw = (self._writer.get(f"{self.key_prefix}/{identifier}") if self._writer
                   else self.vault.get(f"{self.key_prefix}/{identifier}"))
            if raw is None:
                raise SecureStoreError("Encrypted fleet field is missing.")
            if raw == b"\x00" and digest == hashlib.sha256(b"").hexdigest():
                return ""
            if hashlib.sha256(raw).hexdigest() != digest:
                raise SecureStoreError("Encrypted fleet field digest differs.")
            result = raw.decode("utf-8", "strict")
            if len(self._resolved) >= 1024:
                self._resolved.clear()
            self._resolved[value] = result
            return result
        match = _BUNDLE_REF.fullmatch(value)
        if match:
            identifier, digest, key = match.groups()
            bundle = self._bundles.get(identifier)
            if bundle is None:
                raw = self.artifacts.read(self.namespace, identifier)
                if hashlib.sha256(raw).hexdigest() != digest:
                    raise SecureStoreError("Encrypted fleet bundle digest differs.")
                bundle = json.loads(raw)
                if not isinstance(bundle, dict) or not all(
                        isinstance(k, str) and isinstance(v, str) for k, v in bundle.items()):
                    raise SecureStoreError("Encrypted fleet bundle has invalid contents.")
                self._bundles[identifier] = bundle
            try:
                return bundle[key]
            except KeyError as exc:
                raise SecureStoreError("Encrypted fleet bundle entry is missing.") from exc
        if value.startswith(("vault1:", "vaultbundle1:")):
            raise SecureStoreError("Encrypted fleet reference is malformed.")
        return value


_THREAD_FIELDS = threading.local()


def _thread_fields(vault_path: Path) -> FleetFieldVault:
    key = str(Path(vault_path).absolute())
    stores = getattr(_THREAD_FIELDS, "stores", None)
    if stores is None:
        stores = {}
        _THREAD_FIELDS.stores = stores
    if key not in stores:
        stores[key] = FleetFieldVault(Path(vault_path))
    return stores[key]


def open_fleet_connection(path: Path, *, read_only: bool = False) -> FleetConnection:
    path = Path(path)
    if read_only:
        if path.is_symlink() or not path.is_file():
            raise FileNotFoundError("Local fleet database is unavailable.")
        target = path.resolve().as_uri() + "?mode=ro"
        db = sqlite3.connect(target, uri=True, timeout=5, factory=FleetConnection)
    else:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        db = sqlite3.connect(path, timeout=20, isolation_level=None, factory=FleetConnection)
    db.configure_private_fields(_thread_fields(path.parent / "daybreak-vault.sqlite3"))
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA busy_timeout=20000")
    if not read_only:
        db.execute("PRAGMA secure_delete=ON")
    return db


def ensure_fleet_encrypted(db: FleetConnection) -> dict[str, Any]:
    """Migrate legacy plaintext columns with an encrypted recovery artifact."""
    db.execute("CREATE TABLE IF NOT EXISTS fleet_encryption_meta("
               "id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, "
               "backup_artifact_id TEXT NOT NULL, backup_sha256 TEXT NOT NULL, "
               "vacuum_complete INTEGER NOT NULL DEFAULT 0)")
    db.execute("CREATE TABLE IF NOT EXISTS fleet_encryption_checkpoints("
               "version INTEGER PRIMARY KEY, backup_artifact_id TEXT NOT NULL, "
               "backup_sha256 TEXT NOT NULL)")
    row = db.execute("SELECT version,backup_artifact_id,backup_sha256,vacuum_complete "
                     "FROM fleet_encryption_meta WHERE id=1").fetchone()
    if row and row["version"] not in {1, TARGET_VERSION}:
        raise SecureStoreError("Fleet encryption version is unsupported.")
    if row and row["version"] == TARGET_VERSION and row["vacuum_complete"]:
        return {"migrated": False, "backup_artifact_id": row["backup_artifact_id"]}

    db.execute("PRAGMA secure_delete=ON")
    journal_mode = db.execute("PRAGMA journal_mode").fetchone()[0]
    if journal_mode not in {"delete", "wal"}:
        raise SecureStoreError("Fleet journal mode is unsupported for migration.")
    if row is None or row["version"] < TARGET_VERSION:
        db.execute("BEGIN IMMEDIATE")
        old_factory = db.row_factory
        db.row_factory = sqlite3.Row
        try:
            existing = sqlite3.Connection.execute(
                db, "SELECT version,backup_artifact_id,backup_sha256 "
                    "FROM fleet_encryption_meta WHERE id=1").fetchone()
            if existing is not None and existing[0] >= TARGET_VERSION:
                db.rollback()
                return ensure_fleet_encrypted(db)
            source: dict[str, dict[str, dict[str, str]]] = {}
            pending: dict[str, dict[str, dict[str, str]]] = {}
            for table, columns in SENSITIVE_COLUMNS.items():
                present = sqlite3.Connection.execute(
                    db, "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
                if not present:
                    continue
                source[table] = {}
                pending[table] = {}
                for column in columns:
                    rows = sqlite3.Connection.execute(
                        db, f"SELECT rowid,{column} FROM {table}").fetchall()
                    source[table][column] = {
                        str(item[0]): db.private_fields.resolve(str(item[1])) for item in rows}
                    pending[table][column] = {
                        str(item[0]): str(item[1]) for item in rows
                        if not str(item[1]).startswith(("vault1:", "vaultbundle1:"))}
            backup = json.dumps(source, sort_keys=True, separators=(",", ":")).encode("utf-8")
            if not backup or len(backup) > 64 * 1024 * 1024:
                raise SecureStoreError("Fleet recovery snapshot exceeds its bound.")
            stored = db.private_fields.artifacts.put(
                NAMESPACE, "fleet/migration-backup.json", backup, media_type="application/json")
            if db.private_fields.artifacts.read(NAMESPACE, stored["artifact_id"]) != backup:
                raise SecureStoreError("Fleet recovery snapshot did not verify.")
            for table, columns in source.items():
                for column, values in columns.items():
                    plaintext = pending[table][column]
                    if not plaintext:
                        continue
                    raw = json.dumps(plaintext, sort_keys=True, separators=(",", ":")).encode("utf-8")
                    artifact = db.private_fields.artifacts.put(
                        NAMESPACE, f"fleet/{table}-{column}.json", raw, media_type="application/json")
                    if db.private_fields.artifacts.read(NAMESPACE, artifact["artifact_id"]) != raw:
                        raise SecureStoreError("Fleet field bundle did not verify.")
                    refs = [(f"vaultbundle1:{artifact['artifact_id']}:{artifact['sha256']}:{key}", int(key))
                            for key in plaintext]
                    sqlite3.Connection.executemany(
                        db, f"UPDATE {table} SET {column}=? WHERE rowid=?", refs)
            if existing is not None:
                sqlite3.Connection.execute(
                    db, "INSERT OR IGNORE INTO fleet_encryption_checkpoints"
                        "(version,backup_artifact_id,backup_sha256) VALUES(?,?,?)",
                    (existing[0], existing[1], existing[2]))
            sqlite3.Connection.execute(
                db, "INSERT INTO fleet_encryption_meta(id,version,backup_artifact_id,"
                    "backup_sha256,vacuum_complete) VALUES(1,?,?,?,0) "
                    "ON CONFLICT(id) DO UPDATE SET version=excluded.version,"
                    "backup_artifact_id=excluded.backup_artifact_id,"
                    "backup_sha256=excluded.backup_sha256,vacuum_complete=0",
                (TARGET_VERSION, stored["artifact_id"], stored["sha256"]))
            sqlite3.Connection.execute(
                db, "INSERT OR REPLACE INTO fleet_encryption_checkpoints"
                    "(version,backup_artifact_id,backup_sha256) VALUES(?,?,?)",
                (TARGET_VERSION, stored["artifact_id"], stored["sha256"]))
            db.row_factory = old_factory
            for table, columns in source.items():
                for column, values in columns.items():
                    for item in db.execute(f"SELECT rowid,{column} FROM {table}"):
                        if item[column] != values[str(item[0])]:
                            raise SecureStoreError("Fleet migration roundtrip differs.")
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.row_factory = old_factory
    db.execute("VACUUM")
    if journal_mode == "wal":
        checkpoint = db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if checkpoint is None or checkpoint[0]:
            raise SecureStoreError("Fleet WAL still retains pre-migration pages; retry after readers exit.")
    db.execute("UPDATE fleet_encryption_meta SET vacuum_complete=1 WHERE id=1")
    row = db.execute("SELECT backup_artifact_id FROM fleet_encryption_meta WHERE id=1").fetchone()
    return {"migrated": True, "backup_artifact_id": row[0]}
