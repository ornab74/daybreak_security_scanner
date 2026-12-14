"""Authenticated vault storage for BountyStore's private relational text.

The bounty SQLite database keeps IDs, status, and foreign keys. Free text is
replaced by opaque references to AES-GCM rows in the local vault. Legacy text
and search-index copies are retired only after an encrypted recovery artifact
and exact readback have been verified.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import shutil
import sqlite3
import threading
from pathlib import Path
from typing import Any, Iterable

from fleet_encryption import FleetFieldVault, FleetRow
from poc_artifact_store import MAX_ARTIFACT_BYTES
from secure_store import SecureStoreError


NAMESPACE = "bounty-sensitive-records"
VERSION = 1
SENSITIVE_COLUMNS = {
    "engagements": ("program", "handle", "summary", "rules_url"),
    "scopes": ("asset", "notes"),
    "runs": ("name", "target", "summary", "receipt_path"),
    "reports": ("title", "external_id", "body", "report_path"),
    "memories": ("title", "text", "tags"),
    "events": ("detail",),
}
_INSERT = re.compile(
    r"^\s*INSERT(?:\s+OR\s+[A-Z]+)?\s+INTO\s+([A-Z_][A-Z_0-9]*)"
    r"(?:\s*\(([^)]*)\))?\s+VALUES\s*\(([^)]*)\)", re.I | re.S)
_UPDATE = re.compile(r"^\s*UPDATE\s+([A-Z_][A-Z_0-9]*)\s+SET\s+(.+?)\s+WHERE\b",
                     re.I | re.S)
_WRITE = re.compile(r"^\s*(?:INSERT|UPDATE|REPLACE)\b", re.I)


class BountyConnection(sqlite3.Connection):
    """Seal bound private fields before SQLite sees them."""

    def configure_private_fields(self, fields: FleetFieldVault) -> None:
        self.private_fields = fields
        self.row_factory = lambda cursor, values: FleetRow(
            sqlite3.Row(cursor, values), fields.resolve)

    def _protected_parameters(self, sql: str, parameters: Any) -> Any:
        if not isinstance(sql, str):
            raise TypeError("Bounty SQL must be a string.")
        insert = _INSERT.match(sql)
        update = _UPDATE.match(sql)
        sensitive_positions: set[int] = set()
        if insert:
            table = insert.group(1).lower()
            protected = set(SENSITIVE_COLUMNS.get(table, ()))
            if not protected:
                return parameters
            if insert.group(2) is None:
                columns = [row[1].lower() for row in sqlite3.Connection.execute(
                    self, f"PRAGMA table_info({table})")]
            else:
                columns = [name.strip().strip('"`[]').lower()
                           for name in insert.group(2).split(",")]
            values = [value.strip() for value in insert.group(3).split(",")]
            if len(columns) != len(values) or any(value != "?" for value in values):
                raise SecureStoreError("Sensitive bounty insert needs one bound value per column.")
            sensitive_positions = {index for index, name in enumerate(columns)
                                   if name in protected}
        elif update:
            table = update.group(1).lower()
            protected = set(SENSITIVE_COLUMNS.get(table, ()))
            position = 0
            for assignment in update.group(2).split(","):
                left, sep, right = assignment.partition("=")
                name = left.strip().strip('"`[]').lower()
                if name in protected:
                    if not sep or right.strip() != "?":
                        raise SecureStoreError("Sensitive bounty update needs a bound value.")
                    sensitive_positions.add(position)
                position += assignment.count("?")
        elif _WRITE.match(sql) and any(re.search(r"\b" + re.escape(table) + r"\b", sql, re.I)
                                         for table in SENSITIVE_COLUMNS):
            raise SecureStoreError("Unsupported sensitive bounty write shape.")
        if not sensitive_positions:
            return parameters
        if not isinstance(parameters, (tuple, list)):
            raise SecureStoreError("Sensitive bounty writes require positional parameters.")
        result = list(parameters)
        for index in sensitive_positions:
            if index >= len(result) or not isinstance(result[index], str):
                raise SecureStoreError("Sensitive bounty value must be bound text.")
            result[index] = self.private_fields.seal(result[index])
        return tuple(result)

    def execute(self, sql: str, parameters: Any = (), /):
        return super().execute(sql, self._protected_parameters(sql, parameters))

    def executemany(self, sql: str, parameters: Iterable[Any], /):
        return super().executemany(sql, (
            self._protected_parameters(sql, row) for row in parameters))


_THREAD_FIELDS = threading.local()


def _thread_fields(path: Path) -> FleetFieldVault:
    key = str(path.absolute())
    stores = getattr(_THREAD_FIELDS, "stores", None)
    if stores is None:
        stores = {}
        _THREAD_FIELDS.stores = stores
    if key not in stores:
        stores[key] = FleetFieldVault(path, namespace=NAMESPACE, key_prefix="bounty-fields")
    return stores[key]


def open_bounty_connection(path: Path) -> BountyConnection:
    path = Path(path)
    db = sqlite3.connect(path, timeout=20, factory=BountyConnection)
    db.configure_private_fields(_thread_fields(path.parent / "daybreak-vault.sqlite3"))
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA secure_delete=ON")
    db.execute("PRAGMA busy_timeout=20000")
    return db


def ensure_bounty_encrypted(path: Path) -> dict[str, Any]:
    """Migrate each free-text column with a verified, chunked recovery record."""
    path = Path(path)
    with sqlite3.connect(path, timeout=20, isolation_level=None) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=20000")
        db.execute("PRAGMA secure_delete=ON")
        db.execute("CREATE TABLE IF NOT EXISTS bounty_encryption_meta("
                   "id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, "
                   "backup_artifact_id TEXT NOT NULL, backup_sha256 TEXT NOT NULL, "
                   "vacuum_complete INTEGER NOT NULL DEFAULT 0)")
        db.execute("CREATE TABLE IF NOT EXISTS bounty_encryption_checkpoints("
                   "kind TEXT PRIMARY KEY, artifact_id TEXT NOT NULL, sha256 TEXT NOT NULL)")
        meta = db.execute("SELECT * FROM bounty_encryption_meta WHERE id=1").fetchone()
        if meta is not None and meta["version"] != VERSION:
            raise SecureStoreError("Bounty encryption version is unsupported.")
        legacy_fts = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                                "AND name='memories_fts'").fetchone() is not None
        if meta is not None and meta["vacuum_complete"] and not legacy_fts:
            return {"migrated": False, "backup_artifact_id": meta["backup_artifact_id"]}

        fields = _thread_fields(path.parent / "daybreak-vault.sqlite3")
        journal = db.execute("PRAGMA journal_mode").fetchone()[0]
        if journal not in {"delete", "wal"}:
            raise SecureStoreError("Bounty journal mode is unsupported for migration.")
        if meta is None or legacy_fts:
            db.execute("BEGIN IMMEDIATE")
            try:
                current = db.execute("SELECT * FROM bounty_encryption_meta WHERE id=1").fetchone()
                if current is not None and current["vacuum_complete"] and not legacy_fts:
                    db.rollback()
                    return {"migrated": False, "backup_artifact_id": current["backup_artifact_id"]}
                source: dict[str, dict[str, dict[str, str]]] = {}
                pending: dict[str, dict[str, dict[str, str]]] = {}
                for table, columns in SENSITIVE_COLUMNS.items():
                    source[table] = {}
                    pending[table] = {}
                    for column in columns:
                        items = db.execute(f"SELECT rowid,{column} FROM {table}").fetchall()
                        source[table][column] = {
                            str(item[0]): fields.resolve(item[1]) for item in items}
                        pending[table][column] = {
                            str(item[0]): item[1] for item in items
                            if not item[1].startswith(("vault1:", "vaultbundle1:"))}
                backup = json.dumps({"schema": "daybreak.bounty-backup.v1", "fields": source},
                                    sort_keys=True, separators=(",", ":")).encode()
                if not 0 < len(backup) <= MAX_ARTIFACT_BYTES:
                    raise SecureStoreError("Bounty recovery snapshot exceeds its bound.")
                stored = fields.artifacts.put(NAMESPACE, "migration-backup.json", backup,
                                              media_type="application/json")
                if fields.artifacts.read(NAMESPACE, stored["artifact_id"]) != backup:
                    raise SecureStoreError("Bounty recovery snapshot did not verify.")
                for table, columns in pending.items():
                    for column, values in columns.items():
                        if not values:
                            continue
                        raw = json.dumps(values, sort_keys=True,
                                         separators=(",", ":")).encode()
                        artifact = fields.artifacts.put(
                            NAMESPACE, f"fields/{table}-{column}.json", raw,
                            media_type="application/json")
                        if fields.artifacts.read(NAMESPACE, artifact["artifact_id"]) != raw:
                            raise SecureStoreError("Bounty field bundle did not verify.")
                        db.executemany(
                            f"UPDATE {table} SET {column}=? WHERE rowid=?",
                            ((f"vaultbundle1:{artifact['artifact_id']}:"
                              f"{artifact['sha256']}:{rowid}", int(rowid))
                             for rowid in values))
                if legacy_fts:
                    db.execute("DROP TABLE memories_fts")
                db.execute(
                    "INSERT INTO bounty_encryption_meta(id,version,backup_artifact_id,"
                    "backup_sha256,vacuum_complete) VALUES(1,?,?,?,0) "
                    "ON CONFLICT(id) DO UPDATE SET backup_artifact_id=excluded.backup_artifact_id,"
                    "backup_sha256=excluded.backup_sha256,vacuum_complete=0",
                    (VERSION, stored["artifact_id"], stored["sha256"]))
                db.execute("INSERT OR REPLACE INTO bounty_encryption_checkpoints"
                           "(kind,artifact_id,sha256) VALUES('records',?,?)",
                           (stored["artifact_id"], stored["sha256"]))
                for table, columns in source.items():
                    for column, values in columns.items():
                        for item in db.execute(f"SELECT rowid,{column} FROM {table}"):
                            if fields.resolve(item[1]) != values[str(item[0])]:
                                raise SecureStoreError("Bounty migration roundtrip differs.")
                db.commit()
            except Exception:
                db.rollback()
                raise
        db.execute("VACUUM")
        if journal == "wal":
            checkpoint = db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            if checkpoint is None or checkpoint[0]:
                raise SecureStoreError("Bounty WAL retains pre-migration pages; retry after readers exit.")
        db.execute("UPDATE bounty_encryption_meta SET vacuum_complete=1 WHERE id=1")
        row = db.execute("SELECT backup_artifact_id FROM bounty_encryption_meta WHERE id=1").fetchone()
        return {"migrated": True, "backup_artifact_id": row[0]}


def retire_legacy_lance(path: Path) -> dict[str, str] | None:
    """Archive and remove a rebuildable plaintext Lance index after migration."""
    path = Path(path)
    if not path.exists() and not path.is_symlink():
        return None
    if (path.name != "bounty-memory.lancedb" or path.is_symlink() or not path.is_dir()
            or path.resolve().parent != path.parent.resolve()):
        raise SecureStoreError("Legacy bounty search index path is unsafe.")
    files = sorted(item for item in path.rglob("*") if item.is_file())
    if any(item.is_symlink() for item in path.rglob("*")):
        raise SecureStoreError("Legacy bounty search index contains a symbolic link.")
    if sum(item.stat().st_size for item in files) > 40 * 1024 * 1024:
        raise SecureStoreError("Legacy bounty search index exceeds its archive bound.")
    entries = []
    for item in files:
        raw = item.read_bytes()
        entries.append({"path": item.relative_to(path).as_posix(),
                        "sha256": hashlib.sha256(raw).hexdigest(),
                        "data": base64.b64encode(raw).decode("ascii")})
    archive = json.dumps({"schema": "daybreak.bounty-lance-backup.v1", "files": entries},
                         sort_keys=True, separators=(",", ":")).encode()
    fields = _thread_fields(path.parent / "daybreak-vault.sqlite3")
    stored = fields.artifacts.put(NAMESPACE, "legacy-lance-index.json", archive,
                                  media_type="application/json")
    if fields.artifacts.read(NAMESPACE, stored["artifact_id"]) != archive:
        raise SecureStoreError("Legacy bounty index archive did not verify.")
    with sqlite3.connect(path.parent / "bounty-workspace.sqlite3", timeout=20) as db:
        db.execute("INSERT OR REPLACE INTO bounty_encryption_checkpoints"
                   "(kind,artifact_id,sha256) VALUES('lance',?,?)",
                   (stored["artifact_id"], stored["sha256"]))
    shutil.rmtree(path)
    return {"artifact_id": stored["artifact_id"], "sha256": stored["sha256"]}
