"""Authenticated, diskless loader for local AWS workflow implementations.

This public bootstrap contains an allowlist and no workflow source. The source
and a versioned manifest live as chunked AES-GCM artifacts in the local vault.
Importing a module or reading a shell template checks the exact artifact ID,
logical path, and SHA-256 bound by that encrypted manifest. Import alone does
not authorize an AWS command or a candidate verdict.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import importlib
import importlib.abc
import importlib.util
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from types import ModuleType
from typing import Any, Iterable

from poc_artifact_store import PocArtifactStore
from secure_store import SecureStoreError


ROOT = Path(__file__).resolve().parent
NAMESPACE = "workspace"
MANIFEST_PATH = "workflows/manifest.json"
SCHEMA = "daybreak.encrypted-workflow-bundle.v2"
LEGACY_SCHEMA = "daybreak.encrypted-workflow-bundle.v1"
MAX_MANIFEST_BYTES = 64_000
MAX_MODULE_BYTES = 8 * 1024 * 1024
MAX_SHELL_BYTES = 32_000
UPDATE_LOCK_TIMEOUT_SECONDS = 20
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_ARTIFACT_ID = re.compile(r"[0-9a-f]{32}\Z")
_PRIVATE_NAME = re.compile(r"[a-z][a-z0-9]*(?:_[a-z0-9]+){1,5}\Z")
_PRIVATE_ALIAS = re.compile(r"[a-z][a-z0-9_]{0,31}\Z")
_PRIVATE_ENTRYPOINTS = frozenset({"none", "main", "run_cli"})

# Public workflow and shell entrypoints are fixed. Additional private names
# require a bounded grammar and an authenticated manifest registration.
BASE_MODULE_FILES: dict[str, str] = {
    "aws_managed_node": "aws_managed_node.py",
    "warm_node_lock": "warm_node_lock.py",
    "managed_failure_agent": "managed_failure_agent.py",
    "managed_failure_prompt": "managed_failure_prompt.py",
    "warm_node_scheduler": "warm_node_scheduler.py",
    "validation_dispatcher": "validation_dispatcher.py",
    "validation_supervisor": "validation_supervisor.py",
    "validation_harness_worker": "validation_harness_worker.py",
    "validation_harness_review": "validation_harness_review.py",
    "harness_admission": "harness_admission.py",
    "reviewed_harness_runner": "reviewed_harness_runner.py",
    "daybreak_core.stage_source": "daybreak_core/stage_source.py",
    "daybreak_core.stage_patch": "daybreak_core/stage_patch.py",
    "daybreak_core.stage_python": "daybreak_core/stage_python.py",
}
MODULE_FILES = BASE_MODULE_FILES
SHELL_FILES: dict[str, str] = {
    "failure_probe": "managed_repairs/failure_probe.sh",
    "lock_hold_probe": "managed_repairs/lock_hold_probe.sh",
    "parallel_preflight": "managed_repairs/parallel_preflight.sh",
    "ssm_smoke": "managed_repairs/ssm_smoke.sh",
}
CLI_MODULES = frozenset({
    "aws_managed_node", "warm_node_scheduler", "validation_dispatcher",
    "validation_supervisor", "validation_harness_worker", "validation_harness_review",
})


def _logical_path(relative: str) -> str:
    return "workflows/source/" + relative


def _validated_entry(name: str, entry: object, *, relative: str) -> dict[str, str]:
    if not isinstance(entry, dict) or set(entry) != {
            "artifact_id", "artifact_sha256", "logical_path"}:
        raise SecureStoreError("Encrypted workflow manifest contains an unsupported entry.")
    artifact_id = entry.get("artifact_id")
    digest = entry.get("artifact_sha256")
    logical_path = entry.get("logical_path")
    if (not isinstance(artifact_id, str) or not _ARTIFACT_ID.fullmatch(artifact_id) or
            not isinstance(digest, str) or not _SHA.fullmatch(digest) or
            logical_path != _logical_path(relative)):
        raise SecureStoreError("Encrypted workflow entry has invalid provenance.")
    return {"artifact_id": artifact_id, "artifact_sha256": digest,
            "logical_path": logical_path}


def _private_relative(name: str) -> str:
    if (not isinstance(name, str) or len(name) > 80 or
            not _PRIVATE_NAME.fullmatch(name) or name in BASE_MODULE_FILES or
            name in sys.stdlib_module_names):
        raise SecureStoreError("Encrypted private module name is invalid.")
    return name + ".py"


def _private_metadata(value: object) -> dict[str, str]:
    if not isinstance(value, dict) or len(value) > 32:
        raise SecureStoreError("Encrypted private module registry is invalid.")
    result: dict[str, str] = {}
    for name, method in value.items():
        _private_relative(name)
        if not isinstance(method, str) or method not in _PRIVATE_ENTRYPOINTS:
            raise SecureStoreError("Encrypted private module entrypoint is invalid.")
        result[name] = method
    return result


def _validated_aliases(value: object, private_modules: dict[str, str]) -> dict[str, str]:
    if not isinstance(value, dict) or len(value) > 16:
        raise SecureStoreError("Encrypted private alias registry is invalid.")
    aliases: dict[str, str] = {}
    for alias, name in value.items():
        if (not isinstance(alias, str) or not _PRIVATE_ALIAS.fullmatch(alias) or
                not isinstance(name, str) or name not in private_modules):
            raise SecureStoreError("Encrypted private alias is invalid.")
        aliases[alias] = name
    return aliases


class WorkflowBundle:
    """Resolve only exact manifest-bound AES-GCM artifacts."""

    def __init__(self, store: PocArtifactStore | None = None):
        self.store = store or PocArtifactStore()
        try:
            raw = self.store.read_latest(NAMESPACE, MANIFEST_PATH)
        except KeyError as exc:
            raise SecureStoreError("Local encrypted AWS workflow bundle is unavailable.") from exc
        if len(raw) > MAX_MANIFEST_BYTES:
            raise SecureStoreError("Encrypted workflow manifest is too large.")
        self.manifest_sha256 = hashlib.sha256(raw).hexdigest()
        try:
            manifest = json.loads(raw)
        except (UnicodeDecodeError, ValueError) as exc:
            raise SecureStoreError("Encrypted workflow manifest is malformed.") from exc
        if (not isinstance(manifest, dict) or
                not isinstance(manifest.get("created_at"), str) or
                not isinstance(manifest.get("modules"), dict) or
                not isinstance(manifest.get("scripts"), dict) or
                len(manifest["modules"]) > len(BASE_MODULE_FILES) + 32 or
                len(manifest["scripts"]) > len(SHELL_FILES)):
            raise SecureStoreError("Encrypted workflow manifest has an unsupported schema.")
        self.schema = manifest.get("schema")
        if self.schema == SCHEMA and set(manifest) in ({
                "schema", "created_at", "modules", "scripts", "private_modules"}, {
                "schema", "created_at", "modules", "scripts", "private_modules",
                "private_aliases"}):
            self.private_modules = _private_metadata(manifest["private_modules"])
            self.private_aliases = _validated_aliases(
                manifest.get("private_aliases", {}), self.private_modules)
        elif self.schema == LEGACY_SCHEMA and set(manifest) == {
                "schema", "created_at", "modules", "scripts"}:
            # Read old bundles long enough to migrate their authenticated
            # metadata; new writes always use the current schema.
            self.private_modules = _private_metadata({
                name: "none" for name in manifest["modules"]
                if name not in BASE_MODULE_FILES
            })
            self.private_aliases = {}
        else:
            raise SecureStoreError("Encrypted workflow manifest has an unsupported schema.")
        unknown = set(manifest["modules"]) - BASE_MODULE_FILES.keys()
        if unknown != set(self.private_modules):
            raise SecureStoreError("Encrypted private module registry differs from source entries.")
        if set(manifest["scripts"]) - SHELL_FILES.keys():
            raise SecureStoreError("Encrypted shell registry contains an unsupported entry.")
        self.modules = {
            name: _validated_entry(
                name, entry, relative=BASE_MODULE_FILES[name] if name in BASE_MODULE_FILES
                else _private_relative(name))
            for name, entry in manifest["modules"].items()
        }
        self.scripts = {name: _validated_entry(name, entry, relative=SHELL_FILES[name])
                        for name, entry in manifest["scripts"].items()}
        # Provenance is validated once against the vault's authenticated per-
        # artifact manifest. Source bytes are still rechecked on each load.
        indexed = {row["artifact_id"]: row for row in self.store.list(NAMESPACE)}
        for entry in (*self.modules.values(), *self.scripts.values()):
            record = indexed.get(entry["artifact_id"])
            if (record is None or record["logical_path"] != entry["logical_path"] or
                    record["sha256"] != entry["artifact_sha256"]):
                raise SecureStoreError("Encrypted workflow artifact differs from its manifest.")

    def _read(self, entry: dict[str, str]) -> bytes:
        source = self.store.read(NAMESPACE, entry["artifact_id"])
        if hashlib.sha256(source).hexdigest() != entry["artifact_sha256"]:
            raise SecureStoreError("Encrypted workflow source digest changed.")
        return source

    def module_source(self, name: str) -> bytes:
        try:
            entry = self.modules[name]
        except KeyError as exc:
            raise SecureStoreError(f"Workflow module {name} is absent from the active bundle.") from exc
        return self._read(entry)

    def shell_source(self, name: str) -> bytes:
        try:
            entry = self.scripts[name]
        except KeyError as exc:
            raise SecureStoreError(f"Workflow shell template {name} is absent from the active bundle.") from exc
        return self._read(entry)


class WorkflowFinder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def __init__(self, bundle: WorkflowBundle):
        self.bundle = bundle

    def find_spec(self, fullname: str, path=None, target=None):
        if fullname not in self.bundle.modules:
            return None
        return importlib.util.spec_from_loader(
            fullname, self, origin=f"encrypted-workflow-vault:{fullname}")

    def create_module(self, spec):
        return None

    def exec_module(self, module: ModuleType) -> None:
        name = module.__name__
        current = WorkflowBundle(self.bundle.store)
        if current.manifest_sha256 != self.bundle.manifest_sha256:
            raise SecureStoreError(
                "Encrypted workflow changed in this process; restart before loading it.")
        assert_loaded_workflows_current(current, exclude=name)
        source = self.bundle.module_source(name)
        try:
            code = compile(source, f"<encrypted-workflow:{name}>", "exec")
        except (SyntaxError, ValueError) as exc:
            raise SecureStoreError(f"Encrypted workflow module {name} is invalid Python.") from exc
        # This is a path hint for legacy `ROOT = Path(__file__).parent` logic;
        # the loader never opens the nonexistent checkout copy or emits pyc.
        module.__file__ = str(ROOT / self.bundle.modules[name]["logical_path"].removeprefix(
            "workflows/source/"))
        module.__cached__ = None
        module.__daybreak_manifest_sha256__ = self.bundle.manifest_sha256
        module.__daybreak_source_sha256__ = self.bundle.modules[name]["artifact_sha256"]
        exec(code, module.__dict__)


def assert_loaded_workflows_current(bundle: WorkflowBundle, *,
                                    exclude: str | None = None) -> None:
    """Reject an in-process mix of old and newly published source versions."""
    for name in bundle.modules:
        if name == exclude:
            continue
        loaded = sys.modules.get(name)
        if loaded is not None and (
                getattr(loaded, "__daybreak_manifest_sha256__", None) !=
                bundle.manifest_sha256 or
                getattr(loaded, "__daybreak_source_sha256__", None) !=
                bundle.modules[name]["artifact_sha256"]):
            raise SecureStoreError(
                "Encrypted workflow changed in this process; restart before loading it.")


def install_workflow_modules(*, bundle: WorkflowBundle | None = None) -> WorkflowFinder:
    bundle = bundle or WorkflowBundle()
    assert_loaded_workflows_current(bundle)
    from private_poc_loader import install_private_modules
    install_private_modules(store=bundle.store)
    for finder in sys.meta_path:
        if isinstance(finder, WorkflowFinder):
            if finder.bundle.manifest_sha256 != bundle.manifest_sha256:
                finder.bundle = bundle
            return finder
    finder = WorkflowFinder(bundle)
    sys.meta_path.insert(0, finder)
    return finder


def _acquire_update_lock(store: PocArtifactStore) -> int:
    """Bounded exclusive lock for first migration and all later CAS updates."""
    lock_path = store.vault.path.with_name("daybreak-workflow-update.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(lock_path, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError("Workflow update lock is not a regular file.")
        deadline = time.monotonic() + UPDATE_LOCK_TIMEOUT_SECONDS
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return descriptor
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Encrypted workflow update lock timed out.")
                time.sleep(0.1)
    except BaseException:
        os.close(descriptor)
        raise


def migrate_workflow_bundle(source_root: Path, store: PocArtifactStore | None = None,
                            *, module_names: Iterable[str] | None = None,
                            script_names: Iterable[str] | None = None) -> dict[str, Any]:
    """Copy allowlisted files under the bounded update lock; never delete files."""
    store = store or PocArtifactStore()
    descriptor = _acquire_update_lock(store)
    try:
        return _migrate_workflow_bundle_locked(
            source_root, store, module_names=module_names, script_names=script_names)
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def _migrate_workflow_bundle_locked(source_root: Path, store: PocArtifactStore,
                                    *, module_names: Iterable[str] | None = None,
                                    script_names: Iterable[str] | None = None) -> dict[str, Any]:
    source_root = Path(source_root).resolve()
    store = store or PocArtifactStore()
    if store.vault.path.is_symlink():
        raise SecureStoreError("Encrypted workflow vault path cannot be a symbolic link.")
    try:
        store.read_latest(NAMESPACE, MANIFEST_PATH)
    except KeyError:
        pass
    else:
        raise ValueError("Encrypted workflow bundle already exists; use a CAS update.")
    selected_modules = tuple(BASE_MODULE_FILES if module_names is None else module_names)
    selected_scripts = tuple(SHELL_FILES if script_names is None else script_names)
    if (len(set(selected_modules)) != len(selected_modules) or
            len(set(selected_scripts)) != len(selected_scripts) or
            set(selected_modules) - MODULE_FILES.keys() or
            set(selected_scripts) - SHELL_FILES.keys()):
        raise ValueError("Workflow migration selection contains an unsupported name.")
    entries: dict[str, dict[str, dict[str, str]]] = {"modules": {}, "scripts": {}}
    for category, selected, mapping, kind in (
            ("modules", selected_modules, MODULE_FILES, "module"),
            ("scripts", selected_scripts, SHELL_FILES, "script")):
        for name in selected:
            relative = mapping[name]
            source_path = source_root / relative
            if not source_path.parent.resolve().is_relative_to(source_root):
                raise ValueError("Workflow source directory escapes the selected checkout.")
            maximum = MAX_MODULE_BYTES if kind == "module" else MAX_SHELL_BYTES
            source = _read_regular_source(source_path, maximum)
            _validate_update(name, source, kind)
            imported = store.put(NAMESPACE, _logical_path(relative), source,
                                 media_type="text/x-python" if kind == "module" else
                                 "text/x-shellscript")
            entries[category][name] = {
                "artifact_id": imported["artifact_id"],
                "artifact_sha256": imported["sha256"],
                "logical_path": imported["logical_path"],
            }
    manifest = {"schema": SCHEMA, "created_at": datetime.now(timezone.utc).isoformat(),
                "private_modules": {}, "private_aliases": {}, **entries}
    payload = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(payload) > MAX_MANIFEST_BYTES:
        raise ValueError("Workflow manifest exceeds its limit.")
    stored = store.put(NAMESPACE, MANIFEST_PATH, payload,
                       media_type="application/vnd.daybreak.workflow-bundle+json")
    # Read back every authenticated source before reporting a usable bundle.
    active = WorkflowBundle(store)
    for name in active.modules:
        active.module_source(name)
    for name in active.scripts:
        active.shell_source(name)
    return {"manifest_artifact_id": stored["artifact_id"],
            "manifest_sha256": stored["sha256"],
            "module_count": len(active.modules), "script_count": len(active.scripts)}


def _read_regular_source(path: Path, maximum: int) -> bytes:
    """Read an explicit update input without following a symlink or special file."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError("Workflow source cannot be a symbolic link.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ValueError("Workflow source must be an existing regular file.") from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= maximum:
            raise ValueError("Workflow source is not a bounded regular file.")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            content = stream.read(maximum + 1)
        after = os.fstat(descriptor)
        if (len(content) != before.st_size or
                (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) !=
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)):
            raise ValueError("Workflow source changed during import.")
        return content
    finally:
        os.close(descriptor)


def _validate_update(name: str, data: bytes, kind: str, *,
                     private: bool = False) -> dict[str, str]:
    if kind == "module":
        if private:
            try:
                relative = _private_relative(name)
            except SecureStoreError as exc:
                raise ValueError("Private workflow name is invalid.") from exc
        elif name in BASE_MODULE_FILES:
            relative = BASE_MODULE_FILES[name]
        else:
            raise ValueError("Workflow module is not registered.")
    elif kind == "script" and name in SHELL_FILES and not private:
        relative = SHELL_FILES[name]
    else:
        raise ValueError("Workflow update kind or name is not allowlisted.")
    maximum = MAX_MODULE_BYTES if kind == "module" else MAX_SHELL_BYTES
    if not isinstance(data, bytes) or not 0 < len(data) <= maximum:
        raise ValueError("Workflow source is empty or exceeds its byte limit.")
    try:
        data.decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise ValueError("Workflow source must be UTF-8.") from exc
    if kind == "module":
        try:
            compile(data, f"<encrypted-workflow:{name}>", "exec")
        except (SyntaxError, ValueError) as exc:
            raise ValueError("Workflow Python source has invalid syntax.") from exc
    else:
        checked = subprocess.run(["bash", "-n"], input=data, capture_output=True,
                                 timeout=10, check=False)
        if checked.returncode:
            raise ValueError("Workflow shell source failed the bounded syntax check.")
    return {"logical_path": _logical_path(relative),
            "artifact_sha256": hashlib.sha256(data).hexdigest()}


def update_workflow_bytes(name: str, data: bytes, *, kind: str,
                          expected_manifest_sha256: str,
                          private_entrypoint: str | None = None,
                          store: PocArtifactStore | None = None) -> dict[str, Any]:
    """CAS update one workflow from memory; source never reaches plaintext disk.

    `expected_manifest_sha256="new"` creates the first bundle. Every other
    update must bind the exact current encrypted manifest digest. A local
    owner-only file lock serializes cooperating updaters. A failed update
    leaves the previous manifest active; an unreferenced encrypted artifact
    may remain if storage fails after its source row was committed.
    """
    if private_entrypoint is not None and (
            kind != "module" or name in BASE_MODULE_FILES or
            private_entrypoint not in _PRIVATE_ENTRYPOINTS):
        raise ValueError("Private module registration is invalid.")
    if expected_manifest_sha256 != "new" and not _SHA.fullmatch(expected_manifest_sha256):
        raise ValueError("Expected manifest SHA-256 is invalid.")
    store = store or PocArtifactStore()
    if store.vault.path.is_symlink():
        raise SecureStoreError("Encrypted workflow vault path cannot be a symbolic link.")
    descriptor = _acquire_update_lock(store)
    try:
        try:
            active = WorkflowBundle(store)
        except SecureStoreError as exc:
            if "unavailable" not in str(exc):
                raise
            active = None
        current_sha = active.manifest_sha256 if active is not None else "new"
        if current_sha != expected_manifest_sha256:
            raise ValueError("Encrypted workflow manifest changed before this update.")
        private_modules = dict(active.private_modules) if active is not None else {}
        private_aliases = dict(active.private_aliases) if active is not None else {}
        is_private = kind == "module" and name not in BASE_MODULE_FILES
        if is_private and name not in private_modules and private_entrypoint is None:
            raise ValueError("New private module needs an explicit entrypoint policy.")
        if is_private and name not in private_modules and len(private_modules) >= 32:
            raise ValueError("Encrypted private module registry is full.")
        if is_private and name not in private_modules and (ROOT / f"{name}.py").exists():
            raise ValueError("Private module name collides with a checkout file.")
        description = _validate_update(name, data, kind, private=is_private)
        modules = dict(active.modules) if active is not None else {}
        scripts = dict(active.scripts) if active is not None else {}
        imported = store.put(NAMESPACE, description["logical_path"], data,
                             media_type="text/x-python" if kind == "module" else
                             "text/x-shellscript")
        entry = {"artifact_id": imported["artifact_id"], **description}
        if kind == "module":
            modules[name] = entry
            if is_private:
                private_modules[name] = private_entrypoint or private_modules[name]
        else:
            scripts[name] = entry
        manifest = {"schema": SCHEMA, "created_at": datetime.now(timezone.utc).isoformat(),
                    "modules": modules, "scripts": scripts,
                    "private_modules": private_modules,
                    "private_aliases": private_aliases}
        payload = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(payload) > MAX_MANIFEST_BYTES:
            raise ValueError("Workflow manifest exceeds its limit.")
        stored = store.put(NAMESPACE, MANIFEST_PATH, payload,
                           media_type="application/vnd.daybreak.workflow-bundle+json")
        current = WorkflowBundle(store)
        if kind == "module":
            current.module_source(name)
        else:
            current.shell_source(name)
        return {"name": name, "kind": kind, "artifact_id": entry["artifact_id"],
                "source_sha256": entry["artifact_sha256"],
                "manifest_artifact_id": stored["artifact_id"],
                "manifest_sha256": stored["sha256"]}
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def update_workflow_source(name: str, source_file: Path, *, kind: str,
                           expected_manifest_sha256: str,
                           private_entrypoint: str | None = None,
                           store: PocArtifactStore | None = None) -> dict[str, Any]:
    """Import a regular external source file with the same CAS and syntax gates."""
    source_file = Path(source_file)
    if source_file.resolve().is_relative_to(ROOT):
        raise ValueError("Workflow update source must be outside the public checkout.")
    expected_suffix = ".py" if kind == "module" else ".sh" if kind == "script" else None
    if source_file.suffix != expected_suffix:
        raise ValueError("Workflow source extension differs from its allowlisted path.")
    maximum = MAX_MODULE_BYTES if kind == "module" else MAX_SHELL_BYTES
    return update_workflow_bytes(name, _read_regular_source(source_file, maximum),
                                 kind=kind, expected_manifest_sha256=expected_manifest_sha256,
                                 private_entrypoint=private_entrypoint,
                                 store=store)


def _artifact_identity(logical_id: str) -> tuple[str, str]:
    if not isinstance(logical_id, str) or ":" not in logical_id:
        raise ValueError("Workflow ID must be module:NAME or script:NAME.")
    kind, name = logical_id.split(":", 1)
    if kind == "module" and (name in BASE_MODULE_FILES or _PRIVATE_NAME.fullmatch(name)):
        return kind, name
    if kind == "script" and name in SHELL_FILES:
        return kind, name
    raise ValueError("Workflow ID is outside the bounded registry.")


def list_workflow_artifacts(query: str = "", *,
                            bundle: WorkflowBundle | None = None) -> list[dict[str, str]]:
    """Return authenticated metadata, with no source bytes or plaintext files."""
    if not isinstance(query, str) or len(query) > 80:
        raise ValueError("Workflow search query is too long.")
    bundle = bundle or WorkflowBundle()
    rows: list[dict[str, str]] = []
    for kind, entries in (("module", bundle.modules), ("script", bundle.scripts)):
        for name, entry in entries.items():
            logical_id = f"{kind}:{name}"
            if query.casefold() not in logical_id.casefold():
                continue
            rows.append({"id": logical_id, "source_sha256": entry["artifact_sha256"],
                         "artifact_id": entry["artifact_id"],
                         "entrypoint": ("main" if name in CLI_MODULES else
                                        bundle.private_modules.get(name, "none"))
                         if kind == "module" else "none"})
    return sorted(rows, key=lambda row: row["id"])


def workflow_artifact_history(logical_id: str, *, limit: int = 20,
                              bundle: WorkflowBundle | None = None) -> list[dict[str, Any]]:
    """Return bounded, authenticated version metadata for one registered ID."""
    if not 1 <= limit <= 100:
        raise ValueError("Workflow history limit must be between one and 100.")
    bundle = bundle or WorkflowBundle()
    kind, name = _artifact_identity(logical_id)
    active = bundle.modules if kind == "module" else bundle.scripts
    if name not in active:
        raise SecureStoreError("Workflow ID is absent from the active manifest.")
    logical_path = active[name]["logical_path"]
    rows = [row for row in bundle.store.list(NAMESPACE)
            if row["logical_path"] == logical_path]
    history: list[dict[str, Any]] = []
    for row in reversed(rows[-limit:]):
        source = bundle.store.read(NAMESPACE, row["artifact_id"])
        if hashlib.sha256(source).hexdigest() != row["sha256"]:
            raise SecureStoreError("Workflow history source differs from its digest.")
        history.append({"id": logical_id, "artifact_id": row["artifact_id"],
                        "source_sha256": row["sha256"], "size": row["size"],
                        "created_at": row["created_at"],
                        "active": row["artifact_id"] == active[name]["artifact_id"]})
    return history


def read_workflow_artifact(logical_id: str, *, expected_source_sha256: str,
                           artifact_id: str | None = None,
                           bundle: WorkflowBundle | None = None) -> dict[str, Any]:
    """Return authenticated source in memory with its exact version metadata."""
    if not _SHA.fullmatch(expected_source_sha256):
        raise ValueError("Expected source SHA-256 is invalid.")
    bundle = bundle or WorkflowBundle()
    kind, name = _artifact_identity(logical_id)
    active = bundle.modules if kind == "module" else bundle.scripts
    if name not in active:
        raise SecureStoreError("Workflow ID is absent from the active manifest.")
    entry = active[name]
    selected = entry["artifact_id"] if artifact_id is None else artifact_id
    if not _ARTIFACT_ID.fullmatch(selected):
        raise ValueError("Workflow version ID is invalid.")
    if selected == entry["artifact_id"]:
        source = bundle.module_source(name) if kind == "module" else bundle.shell_source(name)
        source_sha = entry["artifact_sha256"]
    else:
        matching = [row for row in bundle.store.list(NAMESPACE)
                    if row["artifact_id"] == selected and
                    row["logical_path"] == entry["logical_path"]]
        if len(matching) != 1:
            raise SecureStoreError("Workflow version is absent from this logical ID.")
        source_sha = matching[0]["sha256"]
        source = bundle.store.read(NAMESPACE, selected)
    if hashlib.sha256(source).hexdigest() != source_sha or source_sha != expected_source_sha256:
        raise SecureStoreError("Workflow source differs from the requested version.")
    return {"id": logical_id, "artifact_id": selected, "source_sha256": source_sha,
            "manifest_sha256": bundle.manifest_sha256,
            "active": selected == entry["artifact_id"], "source": source}


def save_workflow_artifact(logical_id: str, source: bytes, *,
                           expected_manifest_sha256: str,
                           expected_source_sha256: str,
                           private_entrypoint: str | None = None) -> dict[str, Any]:
    """Compile and CAS-save one source version from memory only."""
    kind, name = _artifact_identity(logical_id)
    bundle = WorkflowBundle()
    entries = bundle.modules if kind == "module" else bundle.scripts
    current = entries.get(name)
    current_sha = "new" if current is None else current["artifact_sha256"]
    if (bundle.manifest_sha256 != expected_manifest_sha256 or
            current_sha != expected_source_sha256):
        raise ValueError("Workflow manifest or source changed before this save.")
    if current is None and private_entrypoint is None:
        raise ValueError("A new private module needs an explicit entrypoint policy.")
    return update_workflow_bytes(name, source, kind=kind,
                                 expected_manifest_sha256=expected_manifest_sha256,
                                 private_entrypoint=private_entrypoint)


def run_cli(name: str, args: list[str] | None = None, *,
            expected_source_sha256: str | None = None,
            expected_manifest_sha256: str | None = None) -> int:
    """Run a vault-backed module CLI; every normal gate remains inside it."""
    bundle = WorkflowBundle()
    if (expected_manifest_sha256 is not None and
            bundle.manifest_sha256 != expected_manifest_sha256):
        raise SecureStoreError("Workflow manifest changed before execution.")
    if expected_source_sha256 is not None and (
            name not in bundle.modules or
            bundle.modules[name]["artifact_sha256"] != expected_source_sha256):
        raise SecureStoreError("Workflow source changed before execution.")
    method = "main" if name in CLI_MODULES else bundle.private_modules.get(name, "none")
    if method == "none":
        raise ValueError("Requested workflow has no CLI entrypoint.")
    assert_loaded_workflows_current(bundle)
    install_workflow_modules(bundle=bundle)
    module = importlib.import_module(name)
    previous = sys.argv
    sys.argv = [module.__file__, *(args or [])]
    try:
        if method == "run_cli":
            return int(module.run_cli(list(args or [])))
        return int(module.main())
    finally:
        sys.argv = previous


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    forwarded_run_args: list[str] = []
    if raw_argv[:2] == ["agent", "run"] and "--" in raw_argv:
        separator = raw_argv.index("--")
        forwarded_run_args = raw_argv[separator + 1:]
        raw_argv = raw_argv[:separator]
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    migrate = sub.add_parser("migrate", help="Copy the fixed checkout workflow set to AES-GCM vault")
    migrate.add_argument("--source-root", type=Path, default=ROOT)
    update = sub.add_parser("update", help="CAS-update one allowlisted encrypted workflow")
    selected = update.add_mutually_exclusive_group(required=True)
    selected.add_argument("--module")
    selected.add_argument("--script", choices=sorted(SHELL_FILES))
    update.add_argument("--private-entrypoint", choices=sorted(_PRIVATE_ENTRYPOINTS),
                        help="Required when registering a new private module")
    source = update.add_mutually_exclusive_group(required=True)
    source.add_argument("--source-file", type=Path,
                        help="Import a regular file outside the checkout")
    source.add_argument("--stdin", action="store_true",
                        help="Read source bytes from stdin without a plaintext file")
    update.add_argument("--expected-manifest-sha256", required=True,
                        help="Exact `status` digest, or `new` for the first bundle")
    sub.add_parser("status", help="Print only bundle provenance and names")
    run = sub.add_parser("run", help="Run one encrypted workflow CLI")
    run.add_argument("module")
    run.add_argument("args", nargs=argparse.REMAINDER)
    agent = sub.add_parser("agent", help="Bounded vault source operations for repair agents")
    agent_actions = agent.add_subparsers(dest="agent_action", required=True)
    agent_list = agent_actions.add_parser("list", help="Search active source metadata")
    agent_list.add_argument("--query", default="")
    agent_history = agent_actions.add_parser("history", help="Inspect one source version history")
    agent_history.add_argument("id")
    agent_history.add_argument("--limit", type=int, default=20)
    agent_read = agent_actions.add_parser("read", help="Read authenticated source to stdout")
    agent_read.add_argument("id")
    agent_read.add_argument("--expected-source-sha256", required=True)
    agent_read.add_argument("--artifact-id")
    agent_read.add_argument("--stdout", action="store_true", required=True)
    agent_save = agent_actions.add_parser("save", help="CAS-save compiled source from stdin")
    agent_save.add_argument("id")
    agent_save.add_argument("--expected-manifest-sha256", required=True)
    agent_save.add_argument("--expected-source-sha256", required=True)
    agent_save.add_argument("--private-entrypoint", choices=sorted(_PRIVATE_ENTRYPOINTS))
    agent_save.add_argument("--stdin", action="store_true", required=True)
    agent_run = agent_actions.add_parser("run", help="Run a manifest-approved CLI version")
    agent_run.add_argument("id")
    agent_run.add_argument("--expected-source-sha256", required=True)
    agent_run.add_argument("--timeout-seconds", type=int, default=900)
    child = sub.add_parser("_agent_run_child", help=argparse.SUPPRESS)
    child.add_argument("module")
    child.add_argument("manifest_sha256")
    child.add_argument("source_sha256")
    child.add_argument("args", nargs=argparse.REMAINDER)
    args = parser.parse_args(raw_argv)
    if args.action == "agent":
        if args.agent_action == "list":
            bundle = WorkflowBundle()
            print(json.dumps({"manifest_sha256": bundle.manifest_sha256,
                              "artifacts": list_workflow_artifacts(args.query, bundle=bundle)},
                             sort_keys=True))
            return 0
        if args.agent_action == "history":
            print(json.dumps(workflow_artifact_history(args.id, limit=args.limit),
                             sort_keys=True))
            return 0
        if args.agent_action == "read":
            result = read_workflow_artifact(
                args.id, expected_source_sha256=args.expected_source_sha256,
                artifact_id=args.artifact_id)
            source = result.pop("source")
            print(json.dumps(result, sort_keys=True), file=sys.stderr)
            sys.stdout.buffer.write(source)
            return 0
        if args.agent_action == "save":
            kind, _ = _artifact_identity(args.id)
            maximum = MAX_MODULE_BYTES if kind == "module" else MAX_SHELL_BYTES
            source = sys.stdin.buffer.read(maximum + 1)
            result = save_workflow_artifact(
                args.id, source,
                expected_manifest_sha256=args.expected_manifest_sha256,
                expected_source_sha256=args.expected_source_sha256,
                private_entrypoint=args.private_entrypoint)
            print(json.dumps(result, sort_keys=True))
            return 0
        kind, name = _artifact_identity(args.id)
        if kind != "module":
            raise ValueError("Only modules with a manifest-approved CLI may run.")
        bundle = WorkflowBundle()
        if bundle.modules.get(name, {}).get("artifact_sha256") != args.expected_source_sha256:
            raise SecureStoreError("Workflow source changed before execution.")
        method = "main" if name in CLI_MODULES else bundle.private_modules.get(name, "none")
        if method == "none":
            raise ValueError("Requested workflow has no CLI entrypoint.")
        if not 1 <= args.timeout_seconds <= 1800:
            raise ValueError("Agent run timeout must be between 1 and 1800 seconds.")
        print(json.dumps({"id": args.id, "source_sha256": args.expected_source_sha256,
                          "manifest_sha256": bundle.manifest_sha256,
                          "entrypoint": method,
                          "timeout_seconds": args.timeout_seconds},
                         sort_keys=True), file=sys.stderr)
        process = subprocess.Popen(
            [sys.executable, str(ROOT / "workflow_vault.py"), "_agent_run_child", name,
             bundle.manifest_sha256, args.expected_source_sha256,
             *forwarded_run_args], start_new_session=True)
        try:
            return process.wait(timeout=args.timeout_seconds)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGINT)
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=10)
            return 124
    if args.action == "_agent_run_child":
        return run_cli(args.module, args.args,
                       expected_source_sha256=args.source_sha256,
                       expected_manifest_sha256=args.manifest_sha256)
    if args.action == "migrate":
        print(json.dumps(migrate_workflow_bundle(args.source_root), sort_keys=True))
        return 0
    if args.action == "update":
        name = args.module or args.script
        kind = "module" if args.module else "script"
        if args.stdin:
            maximum = MAX_MODULE_BYTES if kind == "module" else MAX_SHELL_BYTES
            data = sys.stdin.buffer.read(maximum + 1)
            result = update_workflow_bytes(
                name, data, kind=kind,
                expected_manifest_sha256=args.expected_manifest_sha256,
                private_entrypoint=args.private_entrypoint)
        else:
            result = update_workflow_source(
                name, args.source_file, kind=kind,
                expected_manifest_sha256=args.expected_manifest_sha256,
                private_entrypoint=args.private_entrypoint)
        print(json.dumps(result, sort_keys=True))
        return 0
    if args.action == "status":
        bundle = WorkflowBundle()
        print(json.dumps({"schema": bundle.schema, "manifest_sha256": bundle.manifest_sha256,
                          "module_count": len(bundle.modules),
                          "private_module_count": len(bundle.private_modules),
                          "script_count": len(bundle.scripts)},
                         sort_keys=True))
        return 0
    return run_cli(args.module, args.args)


if __name__ == "__main__":
    raise SystemExit(main())
