"""Versioned, chunked AES-GCM storage for local POC source and Studio artifacts.

Only an encrypted manifest makes a version visible. Import never executes code
or removes the source file. Consumers must apply their separate execution and
approval gates after retrieving authenticated bytes.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import uuid
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from secure_store import DEFAULT_VAULT_DB, SecureStoreError, SecureVault


SCHEMA = "daybreak.poc-artifact.v1"
PREFIX = "poc-artifact/"
CHUNK_SIZE = 512 * 1024
MAX_ARTIFACT_BYTES = 128 * 1024 * 1024
_CANDIDATE = re.compile(r"[a-z][a-z0-9-]{1,63}\Z")
_ARTIFACT_ID = re.compile(r"[0-9a-f]{32}\Z")
_SEGMENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\Z")
_SUFFIXES = {".py", ".json", ".jsonl", ".ndjson", ".c", ".patch", ".md", ".sh", ".inc",
             ".go", ".rb", ".png", ".svg", ".txt", ".html", ".sarif", ".csv"}


def _candidate_id(value: str) -> str:
    if not isinstance(value, str) or not _CANDIDATE.fullmatch(value):
        raise ValueError("Candidate namespace must be a lowercase slug.")
    return value


def _logical_path(value: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 160 or "\\" in value:
        raise ValueError("Artifact path must be a bounded relative POSIX path.")
    path = PurePosixPath(value)
    if (path.is_absolute() or path.as_posix() != value or len(path.parts) > 8 or
            any(part in {".", ".."} or not _SEGMENT.fullmatch(part) for part in path.parts) or
            path.suffix.casefold() not in _SUFFIXES):
        raise ValueError("Artifact path is unsafe or has an unsupported extension.")
    return value


def _media_type(value: str) -> str:
    if (not isinstance(value, str) or not 1 <= len(value) <= 120 or
            any(ord(char) < 32 or ord(char) > 126 for char in value)):
        raise ValueError("Artifact media type is invalid.")
    return value


def _id(value: str) -> str:
    if not isinstance(value, str) or not _ARTIFACT_ID.fullmatch(value):
        raise ValueError("Artifact version ID is invalid.")
    return value


def _prefix(candidate_id: str, artifact_id: str) -> str:
    return f"{PREFIX}{_candidate_id(candidate_id)}/{_id(artifact_id)}/"


def _manifest_key(candidate_id: str, artifact_id: str) -> str:
    return _prefix(candidate_id, artifact_id) + "manifest"


def _chunk_key(candidate_id: str, artifact_id: str, index: int) -> str:
    return _prefix(candidate_id, artifact_id) + f"chunk/{index:06d}"


class PocArtifactStore:
    """Store immutable POC versions as independently authenticated vault rows."""

    def __init__(self, vault_path: Path = DEFAULT_VAULT_DB):
        self.vault = SecureVault(Path(vault_path))

    def put(self, candidate_id: str, logical_path: str, data: bytes, *,
            media_type: str = "application/octet-stream") -> dict[str, Any]:
        candidate_id = _candidate_id(candidate_id)
        logical_path = _logical_path(logical_path)
        media_type = _media_type(media_type)
        if not isinstance(data, bytes) or not 0 < len(data) <= MAX_ARTIFACT_BYTES:
            raise ValueError("Artifact must contain 1 byte to 128 MiB.")
        artifact_id = uuid.uuid4().hex
        manifest_key = _manifest_key(candidate_id, artifact_id)
        chunk_hashes: list[str] = []
        written: list[str] = []
        try:
            for index, offset in enumerate(range(0, len(data), CHUNK_SIZE)):
                chunk = data[offset:offset + CHUNK_SIZE]
                key = _chunk_key(candidate_id, artifact_id, index)
                self.vault.put(key, chunk)
                written.append(key)
                chunk_hashes.append(hashlib.sha256(chunk).hexdigest())
            manifest = {
                "schema": SCHEMA, "candidate_id": candidate_id,
                "artifact_id": artifact_id, "logical_path": logical_path,
                "media_type": media_type, "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "chunk_size": CHUNK_SIZE, "chunk_hashes": chunk_hashes,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            self.vault.put(manifest_key, json.dumps(manifest, sort_keys=True).encode("utf-8"),
                           media_type="application/vnd.daybreak.poc-manifest+json")
        except Exception:
            # A manifest is written last; best-effort removal leaves at most
            # inaccessible encrypted orphan chunks after an interrupted write.
            try:
                self.vault.delete(manifest_key)
            except Exception:
                pass
            for key in reversed(written):
                try:
                    self.vault.delete(key)
                except Exception:
                    pass
            raise
        return self._public(manifest)

    def import_file(self, path: Path, *, candidate_id: str,
                    logical_path: str | None = None) -> dict[str, Any]:
        """Read a regular local file without following symlinks; preserve it."""
        path = Path(path)
        name = _logical_path(logical_path if logical_path is not None else path.name)
        if path.is_symlink():
            raise ValueError("Artifact import does not follow symbolic links.")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            descriptor = os.open(path, flags)
        except OSError as exc:
            raise ValueError("Artifact import requires an existing regular file.") from exc
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_ARTIFACT_BYTES:
                raise ValueError("Artifact import requires a regular file of 1 byte to 128 MiB.")
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                data = stream.read(MAX_ARTIFACT_BYTES + 1)
            if len(data) > MAX_ARTIFACT_BYTES or len(data) != info.st_size:
                raise ValueError("Artifact changed during import or exceeds the size limit.")
            after = os.fstat(descriptor)
            if (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) != (
                    info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns):
                raise ValueError("Artifact changed during import.")
        finally:
            os.close(descriptor)
        media_type = ({".py": "text/x-python", ".json": "application/json",
                       ".jsonl": "application/x-ndjson", ".ndjson": "application/x-ndjson",
                       ".png": "image/png", ".svg": "image/svg+xml",
                       ".html": "text/html", ".sarif": "application/sarif+json",
                       ".csv": "text/csv"}
                      .get(PurePosixPath(name).suffix.casefold(), "text/plain"))
        return self.put(candidate_id, name, data, media_type=media_type)

    @staticmethod
    def _public(manifest: dict[str, Any]) -> dict[str, Any]:
        return {key: value for key, value in manifest.items() if key != "chunk_hashes"} | {
            "chunk_count": len(manifest["chunk_hashes"])}

    def _manifest(self, candidate_id: str, artifact_id: str) -> dict[str, Any]:
        raw = self.vault.get(_manifest_key(candidate_id, artifact_id))
        if raw is None:
            raise KeyError((candidate_id, artifact_id))
        try:
            value = json.loads(raw)
            if (not isinstance(value, dict) or value.get("schema") != SCHEMA or
                    value.get("candidate_id") != candidate_id or
                    value.get("artifact_id") != artifact_id):
                raise ValueError("Wrong artifact provenance")
            _logical_path(value["logical_path"])
            _media_type(value["media_type"])
            size = value["size"]
            hashes = value["chunk_hashes"]
            if (type(size) is not int or not 0 < size <= MAX_ARTIFACT_BYTES or
                    value.get("chunk_size") != CHUNK_SIZE or
                    not isinstance(hashes, list) or
                    len(hashes) != (size + CHUNK_SIZE - 1) // CHUNK_SIZE or
                    any(not isinstance(h, str) or not re.fullmatch(r"[0-9a-f]{64}", h)
                        for h in hashes) or
                    not isinstance(value.get("sha256"), str) or
                    not re.fullmatch(r"[0-9a-f]{64}", value["sha256"])):
                raise ValueError("Invalid artifact dimensions or hashes")
            return value
        except (UnicodeDecodeError, ValueError, KeyError, TypeError) as exc:
            raise SecureStoreError("Encrypted POC artifact manifest is invalid.") from exc

    def read(self, candidate_id: str, artifact_id: str) -> bytes:
        candidate_id, artifact_id = _candidate_id(candidate_id), _id(artifact_id)
        manifest = self._manifest(candidate_id, artifact_id)
        parts: list[bytes] = []
        for index, expected_hash in enumerate(manifest["chunk_hashes"]):
            part = self.vault.get(_chunk_key(candidate_id, artifact_id, index))
            expected_size = min(CHUNK_SIZE, manifest["size"] - index * CHUNK_SIZE)
            if (part is None or len(part) != expected_size or
                    hashlib.sha256(part).hexdigest() != expected_hash):
                raise SecureStoreError("Encrypted POC artifact chunk is missing or invalid.")
            parts.append(part)
        data = b"".join(parts)
        if len(data) != manifest["size"] or hashlib.sha256(data).hexdigest() != manifest["sha256"]:
            raise SecureStoreError("Encrypted POC artifact digest does not match.")
        return data

    def list(self, candidate_id: str | None = None) -> list[dict[str, Any]]:
        prefix = PREFIX if candidate_id is None else f"{PREFIX}{_candidate_id(candidate_id)}/"
        values: list[dict[str, Any]] = []
        for key in self.vault.list_keys(prefix):
            if not key.endswith("/manifest"):
                continue
            parts = key.split("/")
            if len(parts) != 4 or parts[0] != PREFIX.rstrip("/"):
                raise SecureStoreError("Encrypted POC artifact key is invalid.")
            values.append(self._public(self._manifest(parts[1], parts[2])))
        return sorted(values, key=lambda row: (row["created_at"], row["artifact_id"]))

    def read_latest(self, candidate_id: str, logical_path: str) -> bytes:
        candidate_id, logical_path = _candidate_id(candidate_id), _logical_path(logical_path)
        versions = [row for row in self.list(candidate_id)
                    if row["logical_path"] == logical_path]
        if not versions:
            raise KeyError((candidate_id, logical_path))
        return self.read(candidate_id, versions[-1]["artifact_id"])
