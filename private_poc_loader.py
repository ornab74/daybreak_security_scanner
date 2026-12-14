"""Load private Daybreak Python modules from authenticated vault artifacts.

The public bootstrap contains no private module names. An encrypted manifest
binds each private name and alias to an exact artifact version and digest.
Install before the first import of a private module.
"""
from __future__ import annotations

import importlib
import importlib.abc
import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType

from poc_artifact_store import PocArtifactStore
from secure_store import SecureStoreError


ROOT = Path(__file__).resolve().parent


class PrivatePocFinder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def __init__(self, store: PocArtifactStore | None = None):
        self.store = store or PocArtifactStore()
        from workflow_vault import WorkflowBundle
        try:
            bundle = WorkflowBundle(self.store)
        except SecureStoreError as exc:
            if "unavailable" not in str(exc):
                raise
            self.private_names = frozenset()
        else:
            self.private_names = frozenset(bundle.private_modules)

    def find_spec(self, fullname: str, path=None, target=None):
        local_ignored = False
        if (fullname not in self.private_names and "." not in fullname and
                (ROOT / ".git").exists() and (ROOT / f"{fullname}.py").is_file()):
            checked = subprocess.run(
                ["git", "check-ignore", "-q", "--", f"{fullname}.py"],
                cwd=ROOT, capture_output=True, timeout=5, check=False,
            )
            local_ignored = checked.returncode == 0
        if fullname not in self.private_names and not local_ignored:
            return None
        return importlib.util.spec_from_loader(fullname, self,
                                                origin=f"encrypted-poc-vault:{fullname}")

    def create_module(self, spec):
        return None

    def exec_module(self, module: ModuleType) -> None:
        name = module.__name__
        from workflow_vault import WorkflowBundle, assert_loaded_workflows_current
        bundle = WorkflowBundle(self.store)
        assert_loaded_workflows_current(bundle, exclude=name)
        if name not in bundle.private_modules:
            raise SecureStoreError("Private module was removed from the active manifest.")
        source = bundle.module_source(name)
        try:
            code = compile(source, f"<encrypted-poc:{name}>", "exec")
        except (SyntaxError, ValueError) as exc:
            raise SecureStoreError(f"Private module {name} has invalid source.") from exc
        # Some legacy modules derive a data path from __file__. The filename is
        # a location hint only; the loader never opens it or emits bytecode.
        module.__file__ = str(ROOT / bundle.modules[name]["logical_path"].removeprefix(
            "workflows/source/"))
        module.__cached__ = None
        module.__daybreak_manifest_sha256__ = bundle.manifest_sha256
        module.__daybreak_source_sha256__ = bundle.modules[name]["artifact_sha256"]
        exec(code, module.__dict__)


def install_private_modules(*, store: PocArtifactStore | None = None) -> PrivatePocFinder:
    for finder in sys.meta_path:
        if isinstance(finder, PrivatePocFinder):
            from workflow_vault import WorkflowBundle, assert_loaded_workflows_current
            try:
                bundle = WorkflowBundle(store or finder.store)
            except SecureStoreError as exc:
                if "unavailable" not in str(exc):
                    raise
                finder.private_names = frozenset()
            else:
                assert_loaded_workflows_current(bundle)
                finder.private_names = frozenset(bundle.private_modules)
            return finder
    finder = PrivatePocFinder(store)
    sys.meta_path.insert(0, finder)
    return finder


def load_private_capability(alias: str) -> ModuleType:
    """Import one private capability by its encrypted, generic alias."""
    from workflow_vault import (WorkflowBundle, assert_loaded_workflows_current,
                                install_workflow_modules)
    try:
        bundle = WorkflowBundle()
    except SecureStoreError as exc:
        if "unavailable" not in str(exc):
            raise
        raise SecureStoreError("Private capability is absent from the local vault.") from exc
    try:
        name = bundle.private_aliases[alias]
    except KeyError as exc:
        raise SecureStoreError("Private capability is absent from the encrypted manifest.") from exc
    assert_loaded_workflows_current(bundle)
    install_workflow_modules(bundle=bundle)
    return importlib.import_module(name)


def run_private_capability(alias: str, args: list[str] | None = None) -> int:
    """Run a manifest-approved private CLI without naming its module publicly."""
    from workflow_vault import WorkflowBundle, run_cli
    try:
        bundle = WorkflowBundle()
    except SecureStoreError as exc:
        if "unavailable" not in str(exc):
            raise
        raise SecureStoreError("Private capability is absent from the local vault.") from exc
    try:
        name = bundle.private_aliases[alias]
    except KeyError as exc:
        raise SecureStoreError("Private capability is absent from the encrypted manifest.") from exc
    return run_cli(name, args)


def main(argv: list[str] | None = None) -> int:
    """Run one encrypted private module without a source file in the checkout."""
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        raise SystemExit("Usage: private_poc_loader.py PRIVATE_MODULE [args]")
    requested, args = argv[0], argv[1:]
    from workflow_vault import WorkflowBundle, run_cli
    bundle = WorkflowBundle()
    name = bundle.private_aliases.get(requested, requested)
    if name not in bundle.private_modules:
        raise SystemExit("Requested private module is not registered.")
    return run_cli(name, args)


if __name__ == "__main__":
    raise SystemExit(main())
