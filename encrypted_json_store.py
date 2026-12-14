"""AES-GCM storage for bounded local JSON receipts with virtual Path handles.

Callers keep their existing receipt paths as identifiers. No JSON source bytes
are written at those paths; an authenticated vault row holds each value.
"""
from __future__ import annotations

import base64
import fcntl
import fnmatch
import hashlib
import json
import os
import re
import stat
import time
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
from typing import Any

from poc_artifact_store import PocArtifactStore
from secure_store import DEFAULT_VAULT_DB, SecureStoreError, SecureVault


SCHEMA = "daybreak.encrypted-json-receipt.v1"
PREFIX = "encrypted-json/"
LARGE_NAMESPACE = "encrypted-json-large"
DIRECT_LIMIT = 6 * 1024 * 1024
MAX_BYTES = 64 * 1024 * 1024
WRITE_LOCK_TIMEOUT_SECONDS = 20
_PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,74}\Z")
_ARTIFACT = re.compile(r"[0-9a-f]{32}\Z")


def _part(value: str) -> str:
    if not isinstance(value, str) or not _PART.fullmatch(value) or ".." in value:
        raise ValueError("Receipt name or directory is invalid.")
    return value


class EncryptedJsonStore:
    """Store one receipt directory in its parent data directory's local vault."""

    def __init__(self, receipt_dir: Path):
        self.receipt_dir = Path(receipt_dir).resolve()
        # The two operational receipt directories retain their existing key
        # identity. Other virtual directories use a bounded path digest so
        # similarly named directories cannot collide in the central vault.
        directory_name = self.receipt_dir.name
        if (self.receipt_dir.parent == DEFAULT_VAULT_DB.parent and
                _PART.fullmatch(directory_name) and len(directory_name) <= 20 and
                directory_name == directory_name.lower()):
            self.bucket = directory_name
        else:
            self.bucket = "path-" + hashlib.sha256(
                os.fsencode(self.receipt_dir)).hexdigest()[:15]
        self.data_dir = DEFAULT_VAULT_DB.parent
        self.vault = SecureVault(DEFAULT_VAULT_DB)

    def _name(self, path: Path) -> str:
        path = Path(path)
        if path.parent.resolve() != self.receipt_dir:
            raise ValueError("Receipt path escapes its encrypted directory.")
        name = _part(path.name)
        if not name.endswith((".json", ".jsonl")):
            raise ValueError("Encrypted receipt requires a JSON or JSONL filename.")
        return name

    def _key(self, name: str) -> str:
        return f"{PREFIX}{self.bucket}/{name.encode('ascii').hex()}"

    @contextmanager
    def _write_lock(self, name: str):
        """Serialize cooperating writers to one virtual receipt key."""
        if self.vault.path.is_symlink():
            raise SecureStoreError("The local receipt vault cannot be a symbolic link.")
        lock_dir = self.data_dir / "encrypted-json-locks"
        lock_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        digest = hashlib.sha256(self._key(name).encode("ascii")).hexdigest()
        lock_path = lock_dir / (digest + ".lock")
        descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT |
                             getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise SecureStoreError("Encrypted receipt lock is not a regular file.")
            deadline = time.monotonic() + WRITE_LOCK_TIMEOUT_SECONDS
            while True:
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Encrypted receipt write lock timed out.")
                    time.sleep(0.05)
            try:
                yield
            finally:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)

    def _payload(self, path: Path) -> dict[str, Any] | None:
        name = self._name(path)
        sealed = self.vault.get(self._key(name))
        if sealed is None:
            return None
        try:
            envelope = json.loads(sealed)
        except (UnicodeDecodeError, ValueError) as exc:
            raise SecureStoreError("Encrypted JSON receipt envelope is malformed.") from exc
        if (not isinstance(envelope, dict) or envelope.get("schema") != SCHEMA or
                envelope.get("bucket") != self.bucket or envelope.get("name") != name or
                not isinstance(envelope.get("size"), int) or
                not 0 < envelope["size"] <= MAX_BYTES or
                not isinstance(envelope.get("mtime_ns"), int) or
                not isinstance(envelope.get("sha256"), str) or
                not re.fullmatch(r"[0-9a-f]{64}", envelope["sha256"])):
            raise SecureStoreError("Encrypted JSON receipt provenance is invalid.")
        return envelope

    def read_bytes(self, path: Path) -> bytes:
        envelope = self._payload(path)
        if envelope is None:
            raise FileNotFoundError(str(path))
        if "raw_base64" in envelope and "artifact_id" not in envelope:
            try:
                source = base64.b64decode(envelope["raw_base64"], validate=True)
            except (ValueError, TypeError) as exc:
                raise SecureStoreError("Encrypted JSON receipt body is malformed.") from exc
        elif "artifact_id" in envelope and "raw_base64" not in envelope:
            artifact_id = envelope["artifact_id"]
            if not isinstance(artifact_id, str) or not _ARTIFACT.fullmatch(artifact_id):
                raise SecureStoreError("Encrypted JSON receipt artifact ID is invalid.")
            source = PocArtifactStore(self.vault.path).read(LARGE_NAMESPACE, artifact_id)
        else:
            raise SecureStoreError("Encrypted JSON receipt body is missing.")
        if len(source) != envelope["size"] or hashlib.sha256(source).hexdigest() != envelope["sha256"]:
            raise SecureStoreError("Encrypted JSON receipt digest differs from its manifest.")
        return source

    def read_text(self, path: Path) -> str:
        return self.read_bytes(path).decode("utf-8", "strict")

    def read_json(self, path: Path) -> dict[str, Any]:
        try:
            value = json.loads(self.read_bytes(path))
        except FileNotFoundError:
            return {}
        except (UnicodeDecodeError, ValueError) as exc:
            raise SecureStoreError("Encrypted JSON receipt has malformed content.") from exc
        return value if isinstance(value, dict) else {}

    def write_bytes(self, path: Path, source: bytes, *, mtime_ns: int | None = None) -> Path:
        name = self._name(path)
        if not isinstance(source, bytes) or not 0 < len(source) <= MAX_BYTES:
            raise ValueError("JSON receipt must contain 1 byte to 64 MiB.")
        if name.endswith(".json"):
            try:
                json.loads(source)
            except (UnicodeDecodeError, ValueError) as exc:
                raise ValueError("JSON receipt content is malformed.") from exc
        requested_ns = time.time_ns() if mtime_ns is None else mtime_ns
        if type(requested_ns) is not int or requested_ns <= 0:
            raise ValueError("Encrypted receipt modification time is invalid.")
        digest = hashlib.sha256(source).hexdigest()
        with self._write_lock(name):
            current = self._payload(path)
            if current is not None:
                if current["sha256"] == digest and current["size"] == len(source):
                    return Path(path)
                if requested_ns <= current["mtime_ns"]:
                    raise SecureStoreError("Stale encrypted receipt write was rejected.")
            envelope: dict[str, Any] = {
                "schema": SCHEMA, "bucket": self.bucket, "name": name,
                "size": len(source), "sha256": digest,
                "mtime_ns": requested_ns,
            }
            if len(source) <= DIRECT_LIMIT:
                envelope["raw_base64"] = base64.b64encode(source).decode("ascii")
            else:
                stored = PocArtifactStore(self.vault.path).put(
                    LARGE_NAMESPACE, f"{self.bucket}/{name}", source,
                    media_type="application/json")
                envelope["artifact_id"] = stored["artifact_id"]
            encoded = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
            self.vault.put(self._key(name), encoded,
                           media_type="application/vnd.daybreak.encrypted-json-receipt+json")
            if self.read_bytes(path) != source:
                raise SecureStoreError("Encrypted JSON receipt roundtrip failed.")
        return Path(path)

    def write_json(self, path: Path, value: dict[str, Any]) -> Path:
        if not isinstance(value, dict):
            raise ValueError("JSON receipt must be an object.")
        source = json.dumps(value, sort_keys=True, indent=2).encode("utf-8")
        return self.write_bytes(path, source)

    def import_file(self, path: Path) -> dict[str, Any]:
        path = Path(path)
        self._name(path)
        if path.is_symlink():
            raise ValueError("Receipt import does not follow symbolic links.")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                             getattr(os, "O_NONBLOCK", 0))
        try:
            before = os.fstat(descriptor)
            if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_BYTES:
                raise ValueError("Receipt import requires a bounded regular file.")
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                source = stream.read(MAX_BYTES + 1)
            after = os.fstat(descriptor)
            if (len(source) != before.st_size or
                    (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) !=
                    (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)):
                raise ValueError("Receipt changed during import.")
            self.write_bytes(path, source, mtime_ns=before.st_mtime_ns)
            return {"name": path.name, "size": len(source),
                    "sha256": hashlib.sha256(source).hexdigest()}
        finally:
            os.close(descriptor)

    def exists(self, path: Path) -> bool:
        return self.vault.exists(self._key(self._name(path)))

    def modified_ns(self, path: Path) -> int:
        envelope = self._payload(path)
        if envelope is None:
            raise FileNotFoundError(str(path))
        return envelope["mtime_ns"]

    def size(self, path: Path) -> int:
        envelope = self._payload(path)
        if envelope is None:
            raise FileNotFoundError(str(path))
        return envelope["size"]

    def glob(self, pattern: str) -> list[Path]:
        if not isinstance(pattern, str) or "/" in pattern or "\\" in pattern:
            raise ValueError("Receipt glob must be a filename pattern.")
        keys = self.vault.list_keys(f"{PREFIX}{self.bucket}/")
        paths = []
        for key in keys:
            try:
                name = bytes.fromhex(key.rsplit("/", 1)[-1]).decode("ascii")
                _part(name)
            except (ValueError, UnicodeDecodeError) as exc:
                raise SecureStoreError("Encrypted receipt index contains an invalid name.") from exc
            if fnmatch.fnmatchcase(name, pattern):
                paths.append(self.receipt_dir / name)
        return paths


@lru_cache(maxsize=24)
def receipt_store(receipt_dir: Path) -> EncryptedJsonStore:
    return EncryptedJsonStore(Path(receipt_dir))


def read_json_receipt(path: Path) -> dict[str, Any]:
    return receipt_store(Path(path).parent).read_json(path)


def read_bytes_receipt(path: Path) -> bytes:
    return receipt_store(Path(path).parent).read_bytes(path)


def read_text_receipt(path: Path) -> str:
    return receipt_store(Path(path).parent).read_text(path)


def write_json_receipt(path: Path, value: dict[str, Any]) -> Path:
    return receipt_store(Path(path).parent).write_json(path, value)


def write_bytes_receipt(path: Path, source: bytes) -> Path:
    return receipt_store(Path(path).parent).write_bytes(path, source)


def receipt_exists(path: Path) -> bool:
    return receipt_store(Path(path).parent).exists(path)


def receipt_glob(directory: Path, pattern: str) -> list[Path]:
    return receipt_store(directory).glob(pattern)


def receipt_modified_ns(path: Path) -> int:
    return receipt_store(Path(path).parent).modified_ns(path)


def receipt_size(path: Path) -> int:
    return receipt_store(Path(path).parent).size(path)
