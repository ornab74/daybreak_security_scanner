"""Source scope, conservative read observations, and encrypted review receipts."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess

from secure_store import SecureVault

SOURCE_EXTENSIONS = {'.py', '.rb', '.go', '.js', '.ts', '.java', '.c', '.cc', '.cpp', '.rs', '.php', '.cs'}
EXCLUDED_PARTS = {'.git', 'vendor', 'node_modules', 'doc', 'docs', 'spec', 'test', 'tests', '__tests__'}


class SourceChanged(RuntimeError):
    """The source identity no longer matches the admitted review."""


def git_bytes(root, *args):
    return subprocess.check_output(['git', '-c', 'core.hooksPath=/dev/null', '-C', str(root), *args],
                                   timeout=20, stderr=subprocess.DEVNULL)


def normalize_scope(root, values=()):
    root = Path(root).resolve(strict=True)
    scopes = []
    for value in values:
        if not isinstance(value, str) or not value.strip():
            raise ValueError('Each source scope must be a nonempty relative path.')
        path = Path(value.strip())
        if path.is_absolute() or '..' in path.parts or '.git' in path.parts:
            raise ValueError('Source scope must remain inside the selected repository.')
        resolved = (root / path).resolve(strict=True)
        resolved.relative_to(root)
        scopes.append(resolved.relative_to(root).as_posix())
    if len(scopes) > 16:
        raise ValueError('At most sixteen source scopes are supported.')
    return tuple(dict.fromkeys(scopes))


def in_scope(path, scopes):
    return not scopes or any(path == scope or path.startswith(scope.rstrip('/') + '/') for scope in scopes)


def tracked_sources(root, scopes=()):
    raw = git_bytes(root, 'ls-files', '-z')
    if len(raw) > 32 * 1024 * 1024:
        raise ValueError('Repository inventory exceeds the supported bound.')
    paths = []
    for name in raw.decode('utf-8', 'strict').split('\0'):
        path = Path(name)
        if (path.suffix in SOURCE_EXTENSIONS and not EXCLUDED_PARTS.intersection(path.parts)
                and in_scope(name, scopes)):
            resolved = (Path(root) / path).resolve(strict=True)
            resolved.relative_to(Path(root).resolve())
            if resolved.is_file() and resolved.stat().st_size <= 1024 * 1024:
                paths.append(name)
    if not paths:
        raise ValueError('The selected scope contains no supported tracked source files.')
    if len(paths) > 50_000:
        raise ValueError('Narrow the scope to at most 50,000 source files.')
    return sorted(set(paths))


def source_identity(root):
    revision = git_bytes(root, 'rev-parse', 'HEAD').decode().strip()
    dirty = git_bytes(root, 'status', '--porcelain', '--untracked-files=no')
    if dirty.strip():
        raise SourceChanged('Tracked source has local modifications; use a clean checkout for this review.')
    return revision


def assert_source(root, expected):
    if source_identity(root) != expected:
        raise SourceChanged('The repository revision changed after campaign admission.')


def read_paths(command, root):
    """Count only literal files in successful simple read commands, never stdout."""
    try:
        tokens = shlex.split(command)
        if len(tokens) >= 3 and Path(tokens[0]).name in {'bash', 'sh'} and tokens[1] in {'-c', '-lc'}:
            tokens = shlex.split(tokens[2])
    except (ValueError, TypeError):
        return []
    if not tokens or any(token in {'|', '||', '&&', ';', '>', '>>', '<'} for token in tokens):
        return []
    operation = Path(tokens[0]).name
    if operation not in {'cat', 'head', 'tail', 'nl', 'sed', 'rg'}:
        return []
    if operation == 'rg' and '--files' in tokens:
        return []
    operands = tokens[1:]
    if operation in {'rg', 'sed'}:
        operands = []
        pattern_seen = False
        index = 1
        while index < len(tokens):
            token = tokens[index]
            if token in {'-e', '--regexp'}:
                pattern_seen = True
                index += 2
                continue
            if token in {'-g', '--glob', '-t', '--type', '-T', '--type-not'}:
                index += 2
                continue
            if token.startswith('-'):
                if not re.fullmatch(r'-[niFswlqcoS]+', token) and token not in {'--line-number', '--fixed-strings', '--ignore-case', '--'}:
                    return []
            elif not pattern_seen:
                pattern_seen = True
            else:
                operands.append(token)
            index += 1
    root = Path(root).resolve()
    result = []
    for token in operands:
        if token.startswith('-') or any(char in token for char in '*?[]`$\n'):
            continue
        try:
            path = (root / token).resolve(strict=True)
            relative = path.relative_to(root).as_posix()
            if '.git' not in Path(relative).parts and path.is_file():
                result.append(relative)
        except (OSError, ValueError):
            continue
    return sorted(set(result))[:128]


def reported_paths(document, root):
    values = document.get('reviewed_paths', [])
    if not isinstance(values, list):
        raise ValueError('reviewed_paths must be an array.')
    result = []
    root = Path(root).resolve()
    for value in values[:128]:
        if not isinstance(value, str):
            continue
        try:
            path = (root / value).resolve(strict=True)
            relative = path.relative_to(root).as_posix()
            if '.git' not in Path(relative).parts and path.is_file():
                result.append(relative)
        except (OSError, ValueError):
            continue
    return sorted(set(result))


class ReviewLedger:
    def __init__(self, data_dir, campaign):
        self.vault = SecureVault(Path(data_dir) / 'daybreak-vault.sqlite3')
        self.prefix = 'review/' + hashlib.sha256(campaign.encode()).hexdigest() + '/'

    def save(self, job, record):
        body = json.dumps(record, sort_keys=True).encode()
        if len(body) > 64 * 1024:
            raise ValueError('Review receipt exceeds 64 KiB.')
        self.vault.put(self.prefix + hashlib.sha256(job.encode()).hexdigest(), body)

    def save_manifest(self, manifest):
        body = json.dumps(manifest, sort_keys=True).encode()
        if len(body) > 8 * 1024 * 1024:
            raise ValueError('The review manifest is too large; narrow the source scope.')
        self.vault.put(self.prefix + 'manifest', body)

    def records(self):
        return [json.loads(self.vault.get(key)) for key in self.vault.list_keys(self.prefix)
                if not key.endswith('/manifest')]

    def manifest(self):
        raw = self.vault.get(self.prefix + 'manifest')
        return json.loads(raw) if raw else {}

    def summary(self, eligible=()):
        records = self.records()
        observed = {path for record in records for path in record.get('observed_paths', [])}
        reported = {path for record in records for path in record.get('reported_paths', [])}
        allowed = set(eligible)
        return {'review_receipts': len(records), 'observed_paths': len(observed),
                'model_reported_paths': len(reported),
                'observed_eligible_paths': len(observed & allowed), 'eligible_paths': len(allowed),
                'observation_kind': 'successful-simple-read-command-paths-not-complete-coverage'}
