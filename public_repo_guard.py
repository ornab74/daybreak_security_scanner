"""Reject local-only candidate material from the Git index before publication.

This checks staged content and outgoing commits. The encrypted local vault is
outside Git. A guard cannot erase copies already published remotely.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
from functools import lru_cache
from pathlib import Path, PurePosixPath


_PUBLIC_VALIDATION_MODULES = frozenset({
    "validation_agent_worker", "validation_monitor", "validation_persistence",
    "validation_queue", "validation_speed", "validation_state",
    "validation_ui_controller",
})
_PUBLIC_POC_MODULES = frozenset({
    "poc_artifact_store", "poc_fleet", "poc_validation",
})
_CANDIDATE_ID = re.compile(
    rb"\b(?:[a-z]{3,}-[0-9a-f]{16}|[A-Z]{2,}-[A-Z]{2,}-[0-9]{3,})\b",
)
_PUBLIC_PATH_INDEX = ".public-paths.sha256"
_PUBLIC_INFRA_DOCS = frozenset({"docs/poc-vault.md"})


@lru_cache(maxsize=1)
def approved_path_hashes() -> frozenset[str]:
    """Read the staged public-path baseline; unknown paths fail closed."""
    result = subprocess.run(
        ["git", "show", ":" + _PUBLIC_PATH_INDEX],
        capture_output=True, check=False,
    )
    if result.returncode:
        raise RuntimeError("The staged public-path baseline is missing.")
    try:
        lines = result.stdout.decode("ascii").splitlines()
    except UnicodeDecodeError as exc:
        raise RuntimeError("The staged public-path baseline is invalid.") from exc
    if not lines or lines != sorted(set(lines)) or any(
        re.fullmatch(r"[0-9a-f]{64}", line) is None for line in lines
    ):
        raise RuntimeError("The staged public-path baseline is malformed.")
    return frozenset(lines)


def private_path(path: str) -> str | None:
    """Classify private paths by shape without listing private filenames."""
    path = path.replace("\\", "/").removeprefix("./")
    parsed = PurePosixPath(path)
    name = parsed.name.lower()
    stem = parsed.stem.lower()
    parts = tuple(part.lower() for part in parsed.parts)
    if ".studio" in name and name.endswith(".json"):
        return "local Studio session"
    if any("poc" in part and "harness" in part for part in parts):
        return "candidate harness artifact"
    if len(parts) > 1 and parts[:2] == ("docs", "demo"):
        return "local mission screenshot"
    if parsed.suffix.lower() in {".c", ".patch", ".inc", ".go", ".rb", ".sh"}:
        return "private source or command artifact"
    if parsed.suffix.lower() == ".png" and not (
        re.fullmatch(r"screenshot[1-4]\.png", path, re.I) or
        path == "docs/review-atlas.png"
    ):
        return "unreviewed image asset"
    if parsed.suffix.lower() == ".svg" and path != "docs/review-atlas.svg":
        return "unreviewed vector asset"
    if path not in _PUBLIC_INFRA_DOCS and len(parts) > 1 and parts[0] == "docs" and (
        name.startswith(("aws-", "kvm-", "warm-", "checkpoint-")) or
        "poc" in name
    ):
        return "private research document"
    if parsed.suffix.lower() == ".py":
        if stem.startswith("test_"):
            return "unit test file"
        if stem.startswith("validation_") and stem not in _PUBLIC_VALIDATION_MODULES:
            return "private validation implementation"
        if stem.startswith("poc_") and stem not in _PUBLIC_POC_MODULES:
            return "private candidate implementation"
        tokens = set(re.split(r"[^a-z0-9]+", stem))
        if tokens.intersection({"aws", "kvm", "managed", "harness",
                                "payload", "exploit", "candidate", "trigger"}) or (
            stem.startswith(("kvm", "warm_node", "stage_", "managed_"))
        ):
            return "private workflow or candidate implementation"
    return None


def publication_issue(path: str, content: bytes) -> str | None:
    """Inspect a staged file without broadly banning reusable app plumbing."""
    reason = private_path(path)
    if reason:
        return reason
    if _CANDIDATE_ID.search(content):
        return "candidate identifier or source embedded in a public file"
    if path != _PUBLIC_PATH_INDEX and hashlib.sha256(path.encode("utf-8")).hexdigest() not in approved_path_hashes():
        return "unregistered public path"
    return None


def indexed_files() -> list[tuple[str, bytes]]:
    listing = subprocess.run(["git", "ls-files", "--cached", "-z"],
                             check=True, capture_output=True).stdout
    result: list[tuple[str, bytes]] = []
    for raw_path in filter(None, listing.split(b"\0")):
        path = raw_path.decode("utf-8", "surrogateescape")
        # Check the index blob, not the worktree copy: the staged bytes are
        # exactly what a commit would publish.
        content = subprocess.run(["git", "show", ":" + path], check=True,
                                 capture_output=True).stdout
        result.append((path, content))
    return result


def outgoing_files(revision_range: str) -> list[tuple[str, bytes]]:
    """Inspect changed blobs in every new commit, including intermediate ones."""
    match = re.fullmatch(r"([0-9a-f]{40,64})\.\.([0-9a-f]{40,64})", revision_range, re.I)
    if match is None:
        raise ValueError("Expected two Git object IDs separated by '..'")
    old, new = match.groups()
    selection = new if set(old) == {"0"} else f"{old}..{new}"
    commits = subprocess.run(["git", "rev-list", "--reverse", selection],
                             check=True, capture_output=True, text=True).stdout.splitlines()
    result: list[tuple[str, bytes]] = []
    for commit in commits:
        names = subprocess.run(
            ["git", "diff-tree", "--root", "-m", "-r", "--no-commit-id",
             "--name-only", "--diff-filter=ACMRT", "-z", commit],
            check=True, capture_output=True).stdout
        for raw_path in set(filter(None, names.split(b"\0"))):
            path = raw_path.decode("utf-8", "surrogateescape")
            content = subprocess.run(["git", "show", f"{commit}:{path}"],
                                     check=True, capture_output=True).stdout
            result.append((path, content))
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--range", dest="revision_range",
                        help="Old and new Git IDs from a pre-push hook, separated by '..'")
    args = parser.parse_args()
    files = outgoing_files(args.revision_range) if args.revision_range else indexed_files()
    issues = {path: reason for path, content in files
              if (reason := publication_issue(path, content))}
    if not issues:
        print("Public repository guard: checked content is clear")
        return 0
    print(f"Public repository guard: {len(issues)} local-only file(s) in checked Git content:",
          file=sys.stderr)
    for path, reason in sorted(issues.items()):
        path_id = hashlib.sha256(path.encode("utf-8")).hexdigest()[:12]
        print(f"  path#{path_id}: {reason}", file=sys.stderr)
    print("Keep local files; remove their tracked index entries before publication.",
          file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
