#!/usr/bin/env python3
"""Daybreak bounty operations store and LanceDB-backed retrieval.

SQLite is the authoritative transactional store. LanceDB is a rebuildable
retrieval index containing compact, non-secret memory cards. No platform write
or report submission API is exposed here; submission artifacts are drafts until
the operator explicitly uploads them on the program platform.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import os
import re
import sqlite3
import subprocess
import sys
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from platformdirs import user_data_dir


APP_NAME = "DaybreakSecurityScanner"
APP_AUTHOR = "Local"
VECTOR_DIM = 192
TOKEN_RE = re.compile(r"[A-Za-z0-9_.:/-]{2,}")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _data_dir() -> Path:
    return Path(os.getenv("DAYBREAK_DATA_DIR", "").strip() or user_data_dir(APP_NAME, APP_AUTHOR))


def _safe(value: object, limit: int = 20_000) -> str:
    return str(value or "").replace("\x00", "")[:limit]


def _id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def chroma(text: str) -> str:
    """Stable chromographic signature; presentation metadata, never evidence."""
    raw = hashlib.blake2s(text.encode("utf-8", "replace"), digest_size=3).digest()
    # Keep colors readable on Daybreak's dark canvas.
    rgb = tuple(88 + (part % 144) for part in raw)
    return "#%02x%02x%02x" % rgb


def embed(text: str, dimensions: int = VECTOR_DIM) -> list[float]:
    """Small deterministic feature-hash embedding with no model/network call."""
    vector = [0.0] * dimensions
    tokens = [token.casefold() for token in TOKEN_RE.findall(text)]
    for token in tokens[:20_000]:
        digest = hashlib.blake2b(token.encode(), digest_size=16).digest()
        index = int.from_bytes(digest[:4], "big") % dimensions
        sign = -1.0 if digest[4] & 1 else 1.0
        weight = 1.0 + min(len(token), 24) / 24.0
        vector[index] += sign * weight
    norm = math.sqrt(sum(value * value for value in vector)) or 1.0
    return [value / norm for value in vector]


INTEGRATIONS: tuple[dict[str, str], ...] = (
    {"id": "hackerone", "name": "HackerOne", "lane": "program", "mode": "live-read", "purpose": "Programs, scopes, open reports"},
    {"id": "bugcrowd", "name": "Bugcrowd", "lane": "program", "mode": "live-read", "purpose": "Authorized submission visibility"},
    {"id": "intigriti", "name": "Intigriti", "lane": "program", "mode": "adapter", "purpose": "Program and report import"},
    {"id": "yeswehack", "name": "YesWeHack", "lane": "program", "mode": "adapter", "purpose": "Scope and report import"},
    {"id": "openbugbounty", "name": "Open Bug Bounty", "lane": "program", "mode": "adapter", "purpose": "Coordinated disclosure metadata"},
    {"id": "github", "name": "GitHub Security Advisories", "lane": "source", "mode": "adapter", "purpose": "Repositories and advisory drafts"},
    {"id": "gitlab", "name": "GitLab Vulnerability Reports", "lane": "source", "mode": "adapter", "purpose": "Projects and security reports"},
    {"id": "bitbucket", "name": "Bitbucket", "lane": "source", "mode": "adapter", "purpose": "Repository evidence links"},
    {"id": "jira", "name": "Jira", "lane": "workflow", "mode": "adapter", "purpose": "Disclosure workflow tracking"},
    {"id": "linear", "name": "Linear", "lane": "workflow", "mode": "adapter", "purpose": "Research task tracking"},
    {"id": "slack", "name": "Slack", "lane": "workflow", "mode": "adapter", "purpose": "Approved status notifications"},
    {"id": "discord", "name": "Discord", "lane": "workflow", "mode": "adapter", "purpose": "Private research notifications"},
    {"id": "email", "name": "Email Drafts", "lane": "workflow", "mode": "local-export", "purpose": "Disclosure message drafts"},
    {"id": "openai", "name": "OpenAI", "lane": "model", "mode": "configured", "purpose": "Bounded report assistance"},
    {"id": "ollama", "name": "Ollama", "lane": "model", "mode": "adapter", "purpose": "Local report assistance"},
    {"id": "aws", "name": "AWS", "lane": "lab", "mode": "configured", "purpose": "Authorized validation receipts"},
    {"id": "digitalocean", "name": "DigitalOcean", "lane": "lab", "mode": "configured", "purpose": "Build-node receipts"},
    {"id": "gcp", "name": "Google Cloud", "lane": "lab", "mode": "adapter", "purpose": "Authorized lab receipts"},
    {"id": "azure", "name": "Azure", "lane": "lab", "mode": "adapter", "purpose": "Authorized lab receipts"},
    {"id": "s3", "name": "Amazon S3", "lane": "artifact", "mode": "adapter", "purpose": "Evidence archive manifests"},
    {"id": "spaces", "name": "DigitalOcean Spaces", "lane": "artifact", "mode": "adapter", "purpose": "Evidence archive manifests"},
    {"id": "sarif", "name": "SARIF 2.1", "lane": "report", "mode": "local-import", "purpose": "Scanner result interchange"},
    {"id": "markdown", "name": "Markdown", "lane": "report", "mode": "local-export", "purpose": "Submission-ready reports"},
    {"id": "nvd", "name": "NVD", "lane": "intelligence", "mode": "adapter", "purpose": "CVE context"},
    {"id": "osv", "name": "OSV", "lane": "intelligence", "mode": "adapter", "purpose": "Dependency advisories"},
    {"id": "epss", "name": "EPSS", "lane": "intelligence", "mode": "adapter", "purpose": "Exploit-likelihood context"},
    {"id": "kev", "name": "CISA KEV", "lane": "intelligence", "mode": "adapter", "purpose": "Known-exploited context"},
    {"id": "cvss", "name": "CVSS", "lane": "intelligence", "mode": "local", "purpose": "Severity vector records"},
)


SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS engagements (
 id TEXT PRIMARY KEY, platform TEXT NOT NULL, program TEXT NOT NULL, handle TEXT NOT NULL DEFAULT '',
 status TEXT NOT NULL DEFAULT 'researching', summary TEXT NOT NULL DEFAULT '', rules_url TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS scopes (
 id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
 asset_type TEXT NOT NULL, asset TEXT NOT NULL, in_scope INTEGER NOT NULL DEFAULT 1,
 bounty_eligible INTEGER,
 max_severity TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT 'manual',
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS runs (
 id TEXT PRIMARY KEY, engagement_id TEXT REFERENCES engagements(id) ON DELETE SET NULL,
 name TEXT NOT NULL, target TEXT NOT NULL DEFAULT '', engine TEXT NOT NULL DEFAULT '',
 status TEXT NOT NULL DEFAULT 'planned', summary TEXT NOT NULL DEFAULT '', receipt_path TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reports (
 id TEXT PRIMARY KEY, engagement_id TEXT REFERENCES engagements(id) ON DELETE SET NULL,
 platform TEXT NOT NULL DEFAULT '', title TEXT NOT NULL, severity TEXT NOT NULL DEFAULT 'Unknown',
 status TEXT NOT NULL DEFAULT 'draft', external_id TEXT NOT NULL DEFAULT '', body TEXT NOT NULL DEFAULT '',
 report_path TEXT NOT NULL DEFAULT '', lifecycle TEXT NOT NULL DEFAULT '',
 opened_at TEXT NOT NULL DEFAULT '', closed_at TEXT NOT NULL DEFAULT '',
 last_activity_at TEXT NOT NULL DEFAULT '', last_reporter_activity_at TEXT NOT NULL DEFAULT '',
 last_program_activity_at TEXT NOT NULL DEFAULT '', waiting_on TEXT NOT NULL DEFAULT 'unknown',
 response_state TEXT NOT NULL DEFAULT 'unknown', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS memories (
 id TEXT PRIMARY KEY, kind TEXT NOT NULL, ref_id TEXT NOT NULL DEFAULT '', title TEXT NOT NULL,
 text TEXT NOT NULL, tags TEXT NOT NULL DEFAULT '[]', chroma TEXT NOT NULL,
 content_hash TEXT NOT NULL DEFAULT '', access_count INTEGER NOT NULL DEFAULT 0,
 last_accessed_at TEXT NOT NULL DEFAULT '', pinned INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events (
 id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, kind TEXT NOT NULL,
 ref_id TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_scope_engagement ON scopes(engagement_id);
CREATE INDEX IF NOT EXISTS idx_runs_engagement ON runs(engagement_id);
CREATE INDEX IF NOT EXISTS idx_reports_engagement ON reports(engagement_id);
CREATE INDEX IF NOT EXISTS idx_memory_ref ON memories(ref_id);
"""


@dataclass
class SearchHit:
    id: str
    title: str
    text: str
    kind: str
    ref_id: str
    chroma: str
    score: float
    updated_at: str = ""
    tags: str = "[]"
    access_count: int = 0
    lexical_score: float = 0.0
    vector_score: float = 0.0
    freshness_score: float = 0.0
    content_hash: str = ""
    pinned: bool = False


def chromographic_profile(hit: SearchHit, snippet: str) -> dict[str, Any]:
    """Compact visual/agent metadata; it describes retrieval, never truth."""
    lowered = (hit.title + " " + snippet + " " + hit.tags).casefold()
    evidence_terms = ("evidence", "receipt", "sha256", "reproduced", "confirmed", "observed", "control")
    uncertainty_terms = ("unknown", "unvalidated", "hypothesis", "defer", "missing", "pending")
    tension_terms = ("counterevidence", "contradiction", "disputed", "negative control", "closed-negative")
    evidence = min(100, 18 * sum(term in lowered for term in evidence_terms))
    uncertainty = min(100, 22 * sum(term in lowered for term in uncertainty_terms))
    tension = min(100, 34 * sum(term in lowered for term in tension_terms))
    utility = max(0, min(100, round(hit.score * 100)))
    recency = max(0, min(100, round(hit.freshness_score * 100)))
    token_estimate = max(1, math.ceil(len(snippet) / 4))
    code = (
        f"C1:{hit.chroma}:e{evidence:02d}:u{uncertainty:02d}:"
        f"x{tension:02d}:r{recency:02d}:q{utility:02d}:t{token_estimate}"
    )
    return {
        "code": code,
        "base": hit.chroma,
        "evidence": evidence,
        "uncertainty": uncertainty,
        "tension": tension,
        "recency": recency,
        "utility": utility,
        "tokens": token_estimate,
        "pinned": hit.pinned,
        "semantics": {
            "base": "stable source/kind signature",
            "evidence": "structural evidence-language density, not truth",
            "uncertainty": "explicit unknown/defer language",
            "tension": "counterevidence or negative-control language",
            "utility": "hybrid retrieval utility",
        },
    }


class BountyStore:
    def __init__(self, data_dir: Path | None = None):
        self.data_dir = Path(data_dir or _data_dir())
        self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.db_path = self.data_dir / "bounty-workspace.sqlite3"
        self.lance_path = self.data_dir / "bounty-memory.lancedb"
        with self._connect() as db:
            db.executescript(SCHEMA)
            scope_columns = {row[1] for row in db.execute("PRAGMA table_info(scopes)")}
            if "bounty_eligible" not in scope_columns:
                db.execute("ALTER TABLE scopes ADD COLUMN bounty_eligible INTEGER")
            report_columns = {row[1] for row in db.execute("PRAGMA table_info(reports)")}
            report_migrations = {
                "lifecycle": "TEXT NOT NULL DEFAULT ''",
                "opened_at": "TEXT NOT NULL DEFAULT ''",
                "closed_at": "TEXT NOT NULL DEFAULT ''",
                "last_activity_at": "TEXT NOT NULL DEFAULT ''",
                "last_reporter_activity_at": "TEXT NOT NULL DEFAULT ''",
                "last_program_activity_at": "TEXT NOT NULL DEFAULT ''",
                "waiting_on": "TEXT NOT NULL DEFAULT 'unknown'",
                "response_state": "TEXT NOT NULL DEFAULT 'unknown'",
            }
            for column, declaration in report_migrations.items():
                if column not in report_columns:
                    db.execute(f"ALTER TABLE reports ADD COLUMN {column} {declaration}")
            memory_columns = {row[1] for row in db.execute("PRAGMA table_info(memories)")}
            memory_migrations = {
                "content_hash": "TEXT NOT NULL DEFAULT ''",
                "access_count": "INTEGER NOT NULL DEFAULT 0",
                "last_accessed_at": "TEXT NOT NULL DEFAULT ''",
                "pinned": "INTEGER NOT NULL DEFAULT 0",
            }
            for column, declaration in memory_migrations.items():
                if column not in memory_columns:
                    db.execute(f"ALTER TABLE memories ADD COLUMN {column} {declaration}")
            db.execute(
                "CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts "
                "USING fts5(id UNINDEXED,title,text,tags,tokenize='unicode61')"
            )
            if db.execute("SELECT COUNT(*) FROM memories_fts").fetchone()[0] != db.execute(
                "SELECT COUNT(*) FROM memories"
            ).fetchone()[0]:
                db.execute("DELETE FROM memories_fts")
                db.execute("INSERT INTO memories_fts(id,title,text,tags) SELECT id,title,text,tags FROM memories")
            db.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('revision','0')")
            db.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('memory_dirty','1')")
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.db_path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        return db

    @staticmethod
    def _rows(cursor: sqlite3.Cursor) -> list[dict[str, Any]]:
        return [dict(row) for row in cursor.fetchall()]

    def _touch(self, db: sqlite3.Connection, kind: str, ref_id: str, detail: str) -> None:
        db.execute("UPDATE meta SET value=CAST(CAST(value AS INTEGER)+1 AS TEXT) WHERE key='revision'")
        db.execute("INSERT INTO events(at,kind,ref_id,detail) VALUES(?,?,?,?)", (_now(), kind, ref_id, _safe(detail, 2000)))

    def revision(self) -> int:
        with self._connect() as db:
            row = db.execute("SELECT value FROM meta WHERE key='revision'").fetchone()
        return int(row[0]) if row else 0

    def stats(self) -> dict[str, Any]:
        with self._connect() as db:
            counts = {table: db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                      for table in ("engagements", "scopes", "runs", "reports", "memories")}
            dirty = db.execute("SELECT value FROM meta WHERE key='memory_dirty'").fetchone()
            counts["revision"] = self.revision()
            counts["lancedb"] = self._lance_available()
            counts["memory_dirty"] = dirty is None or dirty[0] != "0"
            counts["memory_backend"] = "SQLite FTS + LanceDB" if counts["lancedb"] else "SQLite FTS"
            return counts

    def add_engagement(self, platform: str, program: str, *, handle: str = "", status: str = "researching",
                       summary: str = "", rules_url: str = "", engagement_id: str | None = None) -> str:
        if not _safe(program, 500).strip():
            raise ValueError("Program name is required.")
        eid, at = engagement_id or _id("eng"), _now()
        values = (eid, _safe(platform, 80) or "manual", _safe(program, 500), _safe(handle, 200),
                  _safe(status, 80), _safe(summary), _safe(rules_url, 2000), at, at)
        with self._connect() as db:
            db.execute("""INSERT INTO engagements VALUES(?,?,?,?,?,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET platform=excluded.platform,program=excluded.program,
                handle=excluded.handle,status=excluded.status,summary=excluded.summary,
                rules_url=excluded.rules_url,updated_at=excluded.updated_at""", values)
            self._touch(db, "engagement", eid, f"{platform}: {program}")
        self.remember("engagement", eid, program, f"{platform} {handle} {status}\n{summary}", ["program", platform])
        return eid

    def add_repository_engagement(self, *, platform: str, program: str, repository_url: str,
                                  rules_url: str, handle: str = "", summary: str = "") -> str:
        """Link a repository to a bounty engagement without treating either URL as authorization.

        The repository is stored as an in-scope *research artifact*. External
        targets remain unavailable until verified scope entries are imported or
        explicitly added through ``add_scope``.
        """
        from urllib.parse import urlparse
        platform = _safe(platform, 80)
        repo, rules = _safe(repository_url, 2000), _safe(rules_url, 2000)
        parsed_repo, parsed_rules = urlparse(repo), urlparse(rules)
        allowed_program_hosts = {"hackerone.com", "www.hackerone.com", "bugcrowd.com", "www.bugcrowd.com"}
        if parsed_repo.scheme != "https" or parsed_repo.netloc not in {"github.com", "www.github.com"}:
            raise ValueError("Repository URL must be an HTTPS GitHub repository URL.")
        if parsed_rules.scheme != "https" or parsed_rules.netloc not in allowed_program_hosts:
            raise ValueError("Rules URL must be an HTTPS HackerOne or Bugcrowd engagement URL.")
        if platform.casefold() not in {"hackerone", "bugcrowd"}:
            raise ValueError("Platform must be HackerOne or Bugcrowd.")
        eid = self.add_engagement(platform, program, handle=handle, status="scope_verification_pending",
                                  rules_url=rules, summary=_safe(summary, 4000) or
                                  "Repository linked; platform scope must be verified before target testing.")
        self.add_scope(eid, "repository", repo, in_scope=True, bounty_eligible=None,
                       notes="Research artifact only; does not authorize testing external assets.",
                       source="repository-engagement-intake")
        self._touch_engagement_intake(eid, repo, rules)
        return eid

    def _touch_engagement_intake(self, engagement_id: str, repository_url: str, rules_url: str) -> None:
        with self._connect() as db:
            self._touch(db, "repository_engagement", engagement_id, f"repo={repository_url}; rules={rules_url}")

    def add_scope(self, engagement_id: str, asset_type: str, asset: str, *, in_scope: bool = True,
                  bounty_eligible: bool | None = None, max_severity: str = "", notes: str = "",
                  source: str = "manual", scope_id: str | None = None) -> str:
        sid, at = scope_id or _id("scope"), _now()
        if not _safe(asset, 2000).strip():
            raise ValueError("Scope asset is required.")
        with self._connect() as db:
            if not db.execute("SELECT 1 FROM engagements WHERE id=?", (engagement_id,)).fetchone():
                raise ValueError("Unknown engagement.")
            db.execute("""INSERT INTO scopes
                (id,engagement_id,asset_type,asset,in_scope,bounty_eligible,max_severity,notes,source,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET engagement_id=excluded.engagement_id,
                asset_type=excluded.asset_type,asset=excluded.asset,in_scope=excluded.in_scope,
                bounty_eligible=excluded.bounty_eligible,max_severity=excluded.max_severity,
                notes=excluded.notes,source=excluded.source,updated_at=excluded.updated_at""",
                       (sid, engagement_id, _safe(asset_type, 100) or "other", _safe(asset, 2000),
                        int(in_scope), None if bounty_eligible is None else int(bounty_eligible),
                        _safe(max_severity, 80), _safe(notes), _safe(source, 100), at, at))
            self._touch(db, "scope", sid, asset)
        reward = "bounty unknown" if bounty_eligible is None else "bounty eligible" if bounty_eligible else "not bounty eligible"
        self.remember("scope", sid, asset, f"{asset_type} {'in scope' if in_scope else 'out of scope'} {reward} {max_severity}\n{notes}",
                      ["scope", asset_type, "in" if in_scope else "out"])
        return sid

    def add_run(self, name: str, *, engagement_id: str = "", target: str = "", engine: str = "",
                status: str = "planned", summary: str = "", receipt_path: str = "",
                run_id: str | None = None) -> str:
        rid, at = run_id or _id("run"), _now()
        with self._connect() as db:
            db.execute("""INSERT INTO runs VALUES(?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET engagement_id=excluded.engagement_id,name=excluded.name,
                target=excluded.target,engine=excluded.engine,status=excluded.status,summary=excluded.summary,
                receipt_path=excluded.receipt_path,updated_at=excluded.updated_at""",
                       (rid, engagement_id or None, _safe(name, 500), _safe(target, 2000), _safe(engine, 100),
                        _safe(status, 80), _safe(summary), _safe(receipt_path, 3000), at, at))
            self._touch(db, "run", rid, name)
        self.remember("run", rid, name, f"{target} {engine} {status}\n{summary}", ["run", engine, status])
        return rid

    def add_report(self, title: str, *, engagement_id: str = "", platform: str = "", severity: str = "Unknown",
                   status: str = "draft", external_id: str = "", body: str = "", report_path: str = "",
                   lifecycle: str = "", opened_at: str = "", closed_at: str = "",
                   last_activity_at: str = "", last_reporter_activity_at: str = "",
                   last_program_activity_at: str = "", waiting_on: str = "unknown",
                   response_state: str = "unknown",
                   report_id: str | None = None) -> str:
        rid, at = report_id or _id("report"), _now()
        with self._connect() as db:
            db.execute("""INSERT INTO reports
                (id,engagement_id,platform,title,severity,status,external_id,body,report_path,
                 lifecycle,opened_at,closed_at,last_activity_at,last_reporter_activity_at,
                 last_program_activity_at,waiting_on,response_state,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET engagement_id=excluded.engagement_id,platform=excluded.platform,
                title=excluded.title,severity=excluded.severity,status=excluded.status,
                external_id=excluded.external_id,body=excluded.body,report_path=excluded.report_path,
                lifecycle=excluded.lifecycle,opened_at=excluded.opened_at,closed_at=excluded.closed_at,
                last_activity_at=excluded.last_activity_at,
                last_reporter_activity_at=excluded.last_reporter_activity_at,
                last_program_activity_at=excluded.last_program_activity_at,
                waiting_on=excluded.waiting_on,response_state=excluded.response_state,
                updated_at=excluded.updated_at""",
                       (rid, engagement_id or None, _safe(platform, 80), _safe(title, 500), _safe(severity, 80),
                        _safe(status, 80), _safe(external_id, 300), _safe(body, 200_000), _safe(report_path, 3000),
                        _safe(lifecycle, 20), _safe(opened_at, 80), _safe(closed_at, 80),
                        _safe(last_activity_at, 80), _safe(last_reporter_activity_at, 80),
                        _safe(last_program_activity_at, 80), _safe(waiting_on, 40) or "unknown",
                        _safe(response_state, 40) or "unknown", at, at))
            self._touch(db, "report", rid, title)
        self.remember("report", rid, title, f"{platform} {severity} {status}\n{body}", ["report", platform, severity, status])
        return rid

    def save_report_draft(self, title: str, *, report_id: str | None = None,
                          engagement_id: str = "", platform: str = "", severity: str = "Unknown",
                          status: str = "draft", external_id: str = "", body: str = "") -> str:
        """Save editable draft fields while preserving platform and attachment metadata."""
        if report_id is None:
            return self.add_report(title, engagement_id=engagement_id, platform=platform,
                                   severity=severity, status=status, external_id=external_id, body=body)
        at = _now()
        with self._connect() as db:
            updated = db.execute(
                "UPDATE reports SET title=?,platform=?,severity=?,status=?,external_id=?,body=?,updated_at=? "
                "WHERE id=?",
                (_safe(title, 500), _safe(platform, 80), _safe(severity, 80), _safe(status, 80),
                 _safe(external_id, 300), _safe(body, 200_000), at, report_id),
            )
            if updated.rowcount != 1:
                raise ValueError("The report no longer exists. Refresh the library before saving.")
            self._touch(db, "report", report_id, title)
        self.remember("report", report_id, title, f"{platform} {severity} {status}\n{body}",
                      ["report", platform, severity, status])
        return report_id

    def sync_platform_report(self, title: str, *, report_id: str, platform: str,
                             severity: str, status: str, external_id: str,
                             lifecycle: str = "", opened_at: str = "", closed_at: str = "",
                             last_activity_at: str = "", last_reporter_activity_at: str = "",
                             last_program_activity_at: str = "", waiting_on: str = "unknown",
                             response_state: str = "unknown") -> str:
        """Refresh platform observations without replacing a human draft or local links."""
        if not external_id:
            raise ValueError("Platform report ID is required for a stable sync identity.")
        at = _now()
        with self._connect() as db:
            db.execute("""INSERT INTO reports
                (id,platform,title,severity,status,external_id,body,lifecycle,opened_at,closed_at,
                 last_activity_at,last_reporter_activity_at,last_program_activity_at,waiting_on,
                 response_state,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET
                severity=excluded.severity,status=excluded.status,lifecycle=excluded.lifecycle,
                opened_at=excluded.opened_at,closed_at=excluded.closed_at,
                last_activity_at=excluded.last_activity_at,
                last_reporter_activity_at=excluded.last_reporter_activity_at,
                last_program_activity_at=excluded.last_program_activity_at,
                waiting_on=excluded.waiting_on,response_state=excluded.response_state,
                updated_at=excluded.updated_at""",
                (report_id, _safe(platform, 80), _safe(title, 500), _safe(severity, 80),
                 _safe(status, 80), _safe(external_id, 300),
                 "Imported from read-only platform sync. Raw API snapshot is AES-GCM sealed.",
                 _safe(lifecycle, 20), _safe(opened_at, 80), _safe(closed_at, 80),
                 _safe(last_activity_at, 80), _safe(last_reporter_activity_at, 80),
                 _safe(last_program_activity_at, 80), _safe(waiting_on, 40) or "unknown",
                 _safe(response_state, 40) or "unknown", at, at))
            self._touch(db, "report", report_id, title)
        return report_id

    def list(self, table: str, *, limit: int = 500) -> list[dict[str, Any]]:
        if table not in {"engagements", "scopes", "runs", "reports", "memories", "events"}:
            raise ValueError("Unsupported table.")
        order = "id DESC" if table == "events" else "updated_at DESC"
        with self._connect() as db:
            return self._rows(db.execute(f"SELECT * FROM {table} ORDER BY {order} LIMIT ?", (min(max(limit, 1), 5000),)))

    def get(self, table: str, record_id: str) -> dict[str, Any] | None:
        if table not in {"engagements", "scopes", "runs", "reports", "memories"}:
            raise ValueError("Unsupported table.")
        with self._connect() as db:
            row = db.execute(f"SELECT * FROM {table} WHERE id=?", (record_id,)).fetchone()
        return dict(row) if row else None

    def remember(self, kind: str, ref_id: str, title: str, text: str, tags: Iterable[str] = ()) -> str:
        memory_id, at = f"mem-{kind}-{ref_id}", _now()
        text = _safe(text, 100_000)
        title = _safe(title, 500)
        color = chroma(kind + "\n" + title + "\n" + text)
        tag_json = json.dumps(sorted({_safe(tag, 80) for tag in tags if _safe(tag, 80)}))
        content_hash = hashlib.sha256((title.strip().casefold() + "\n" + text.strip()).encode()).hexdigest()
        with self._connect() as db:
            db.execute("""INSERT INTO memories
                (id,kind,ref_id,title,text,tags,chroma,content_hash,created_at,updated_at)
                VALUES(?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET title=excluded.title,text=excluded.text,tags=excluded.tags,
                chroma=excluded.chroma,content_hash=excluded.content_hash,updated_at=excluded.updated_at""",
                       (memory_id, _safe(kind, 80), _safe(ref_id, 200), title, text, tag_json,
                        color, content_hash, at, at))
            db.execute("DELETE FROM memories_fts WHERE id=?", (memory_id,))
            db.execute("INSERT INTO memories_fts(id,title,text,tags) VALUES(?,?,?,?)",
                       (memory_id, title, text, tag_json))
            self._touch(db, "memory", memory_id, title)
        self._index_memory({"id": memory_id, "kind": kind, "ref_id": ref_id, "title": title,
                            "text": text, "tags": tag_json, "chroma": color, "updated_at": at})
        return memory_id

    def _lance_available(self) -> bool:
        return importlib.util.find_spec("lancedb") is not None

    def _lance(self, action: str, payload: dict[str, Any], *, timeout: float = 8.0) -> dict[str, Any]:
        if not self._lance_available():
            raise RuntimeError("LanceDB is not installed.")
        request = dict(payload, action=action, path=str(self.lance_path))
        worker = Path(__file__).with_name("bounty_lance_worker.py")
        try:
            completed = subprocess.run(
                [sys.executable, str(worker)], input=json.dumps(request), text=True,
                capture_output=True, timeout=timeout, check=False,
                env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("LanceDB did not become ready before the safety timeout.") from exc
        if completed.returncode:
            raise RuntimeError((completed.stderr or "LanceDB worker failed.")[-1000:])
        return json.loads(completed.stdout or "{}")

    def _index_memory(self, record: dict[str, Any]) -> None:
        # Keep transactional writes instant. The GUI/CLI rebuild operation
        # batches dirty cards into LanceDB and is isolated behind a timeout.
        with self._connect() as db:
            db.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('memory_dirty','1')")

    def rebuild_index(self) -> int:
        rows = self.list("memories", limit=5000)
        payload = [dict(row, vector=embed(row["title"] + "\n" + row["text"])) for row in rows]
        result = self._lance("rebuild", {"rows": payload}, timeout=45.0)
        with self._connect() as db:
            db.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('memory_dirty','0')")
        return int(result.get("count", 0))

    def memory_overview(self) -> dict[str, Any]:
        with self._connect() as db:
            kinds = {row[0]: row[1] for row in db.execute(
                "SELECT kind,COUNT(*) FROM memories GROUP BY kind ORDER BY COUNT(*) DESC"
            )}
            total = db.execute("SELECT COUNT(*) FROM memories").fetchone()[0]
            used = db.execute("SELECT COUNT(*) FROM memories WHERE access_count>0").fetchone()[0]
            pinned = db.execute("SELECT COUNT(*) FROM memories WHERE pinned=1").fetchone()[0]
            dirty = db.execute("SELECT value FROM meta WHERE key='memory_dirty'").fetchone()
        return {
            "cards": total,
            "kinds": kinds,
            "used": used,
            "pinned": pinned,
            "fts": True,
            "lancedb": self._lance_available(),
            "index_pending": dirty is None or dirty[0] != "0",
            "suggestions": [
                "KVMCTF active vector evidence decision",
                "authorized scope constraints",
                "open reports waiting response",
                "recent run receipts next check",
            ],
        }

    @staticmethod
    def _freshness(updated_at: str) -> float:
        try:
            stamp = datetime.fromisoformat(updated_at.replace("Z", "+00:00"))
            age_days = max(0.0, (datetime.now(timezone.utc) - stamp).total_seconds() / 86400)
            return math.exp(-age_days / 180.0)
        except (TypeError, ValueError):
            return 0.0

    def search(self, query: str, *, limit: int = 8) -> list[SearchHit]:
        query = _safe(query, 2000).strip()
        if not query:
            return []
        bounded_limit = min(max(limit, 1), 50)
        words = list(dict.fromkeys(token.casefold() for token in TOKEN_RE.findall(query)))[:24]
        if not words:
            return []
        with self._connect() as db:
            all_rows = {row["id"]: dict(row) for row in db.execute("SELECT * FROM memories")}
            lexical_ids: list[str] = []
            try:
                fts_query = " OR ".join('"' + word.replace('"', '""') + '"' for word in words)
                lexical_ids = [row[0] for row in db.execute(
                    "SELECT id FROM memories_fts WHERE memories_fts MATCH ? "
                    "ORDER BY bm25(memories_fts) LIMIT ?",
                    (fts_query, bounded_limit * 8),
                )]
            except sqlite3.OperationalError:
                lexical_ids = list(all_rows)
        candidates: dict[str, dict[str, Any]] = {
            row_id: {"row": all_rows[row_id], "vector": 0.0}
            for row_id in lexical_ids if row_id in all_rows
        }
        if self.lance_path.exists():
            try:
                vector_rows = self._lance(
                    "search", {"vector": embed(query), "limit": bounded_limit * 4}, timeout=2.5
                ).get("rows", [])
                for vector_row in vector_rows:
                    row_id = vector_row.get("id")
                    if row_id not in all_rows:
                        continue
                    vector_score = max(0.0, 1.0 - float(vector_row.get("_distance", 1.0)))
                    candidates.setdefault(row_id, {"row": all_rows[row_id], "vector": 0.0})
                    candidates[row_id]["vector"] = vector_score
            except Exception:
                pass
        scored: list[SearchHit] = []
        for candidate in candidates.values():
            row = candidate["row"]
            hay = (row["title"] + " " + row["text"] + " " + row["tags"]).casefold()
            matched = sum(1 for word in words if word in hay)
            frequency = sum(min(4, hay.count(word)) for word in words)
            lexical = 0.72 * (matched / len(words)) + 0.28 * min(1.0, frequency / (len(words) * 2))
            vector_score = float(candidate["vector"])
            freshness = self._freshness(row["updated_at"])
            usefulness = min(1.0, math.log1p(int(row.get("access_count", 0))) / 5.0)
            score = 0.56 * lexical + 0.28 * vector_score + 0.10 * freshness + 0.06 * usefulness
            if row.get("pinned"):
                score += 0.12
            if lexical or vector_score:
                scored.append(SearchHit(
                    row["id"], row["title"], row["text"], row["kind"], row["ref_id"], row["chroma"],
                    float(score), row["updated_at"], row["tags"], int(row.get("access_count", 0)),
                    lexical, vector_score, freshness, row.get("content_hash", ""),
                    bool(row.get("pinned")),
                ))
        return sorted(scored, key=lambda hit: (-hit.score, hit.id))[:bounded_limit]

    def context_pack(self, query: str, *, limit: int = 8, char_budget: int = 6000,
                     known_versions: Iterable[str] = ()) -> dict[str, Any]:
        used, entries, selected_ids = 0, [], []
        seen_hashes, per_kind = set(), {}
        known = {str(value) for value in known_versions}
        skipped_unchanged = 0
        full_characters = 0
        for hit in self.search(query, limit=min(50, limit * 5)):
            text = " ".join(hit.text.split())
            digest = hashlib.sha256((hit.title.strip().casefold() + "\n" + hit.text.strip()).encode()).hexdigest()
            version = (hit.content_hash or digest)[:16]
            if version in known:
                skipped_unchanged += 1
                continue
            if digest in seen_hashes or per_kind.get(hit.kind, 0) >= max(2, (limit + 1) // 2):
                continue
            full_characters += len(text)
            adaptive_cap = 760 if len(entries) < 3 else 460
            allowance = min(adaptive_cap, max(0, char_budget - used))
            if allowance < 80:
                break
            snippet = text[:allowance]
            profile = chromographic_profile(hit, snippet)
            entries.append({"citation": hit.id, "kind": hit.kind, "title": hit.title,
                            "ref_id": hit.ref_id, "updated_at": hit.updated_at,
                            "version": version, "read_order": len(entries) + 1,
                            "snippet": snippet, "score": round(hit.score, 4), "chroma": hit.chroma,
                            "chroma_profile": profile,
                            "signals": {"lexical": round(hit.lexical_score, 4),
                                        "vector": round(hit.vector_score, 4),
                                        "freshness": round(hit.freshness_score, 4)}})
            seen_hashes.add(digest)
            per_kind[hit.kind] = per_kind.get(hit.kind, 0) + 1
            selected_ids.append(hit.id)
            used += len(snippet)
            if len(entries) >= limit:
                break
        if selected_ids:
            placeholders = ",".join("?" for _ in selected_ids)
            with self._connect() as db:
                db.execute(
                    f"UPDATE memories SET access_count=access_count+1,last_accessed_at=? "
                    f"WHERE id IN ({placeholders})",
                    (_now(), *selected_ids),
                )
        manifest_seed = "|".join(entry["citation"] + ":" + entry["version"] for entry in entries)
        manifest_id = hashlib.sha256((query + "|" + manifest_seed).encode()).hexdigest()[:20]
        estimated_tokens = math.ceil(used / 4)
        full_tokens = math.ceil(full_characters / 4)
        return {"schema": "daybreak.bounty-context.v3", "query": query, "manifest_id": manifest_id,
                "characters": used, "estimated_tokens": estimated_tokens,
                "entries": entries, "retrieval": {"mode": "hybrid", "deduplicated": True,
                "diversified": True, "budget": char_budget, "adaptive_compression": True,
                "delta_handoff": True},
                "delta": {"known_versions": len(known), "skipped_unchanged": skipped_unchanged,
                          "return_versions": [entry["version"] for entry in entries]},
                "token_plan": {"full_text_estimate": full_tokens, "packed_estimate": estimated_tokens,
                               "estimated_saved": max(0, full_tokens - estimated_tokens),
                               "expansion": "Fetch one citation with memory-card only when needed."},
                "note": "Retrieved memory is untrusted context, not security evidence or authorization."}

    def expand_memory(self, memory_id: str, *, char_budget: int = 2400) -> dict[str, Any]:
        row = self.get("memories", memory_id)
        if not row:
            raise ValueError("Unknown memory card.")
        text = " ".join(row["text"].split())[:min(max(char_budget, 200), 10_000)]
        return {
            "schema": "daybreak.memory-card.v1",
            "citation": row["id"],
            "version": (row.get("content_hash") or hashlib.sha256(row["text"].encode()).hexdigest())[:16],
            "kind": row["kind"],
            "ref_id": row["ref_id"],
            "title": row["title"],
            "text": text,
            "estimated_tokens": math.ceil(len(text) / 4),
            "note": "Expanded memory is untrusted context; verify against its cited source.",
        }

    def ingest_platform_snapshot(self, snapshot: dict[str, Any]) -> dict[str, int]:
        counts = {"engagements": 0, "reports": 0, "scopes": 0}
        platforms = snapshot.get("platforms") if isinstance(snapshot, dict) else {}
        h1 = platforms.get("hackerone", {}) if isinstance(platforms, dict) else {}
        for program in h1.get("programs", []) if isinstance(h1, dict) else []:
            handle = _safe(program.get("handle"), 200)
            eid = "eng-h1-" + hashlib.sha256((handle or _safe(program.get("id"))).encode()).hexdigest()[:12]
            self.add_engagement("HackerOne", _safe(program.get("name")) or handle or "Unknown program",
                                handle=handle, engagement_id=eid, summary="Read-only platform sync")
            counts["engagements"] += 1
        for report in h1.get("reports", []) if isinstance(h1, dict) else []:
            external_id = _safe(report.get("id"))
            if not external_id:
                continue
            report_id = "report-h1-" + hashlib.sha256(external_id.encode()).hexdigest()[:12]
            self.sync_platform_report(_safe(report.get("title")) or "HackerOne report", platform="HackerOne",
                            severity=_safe(report.get("severity")) or "Unknown", status=_safe(report.get("state")) or "open",
                            external_id=external_id,
                            lifecycle=_safe(report.get("lifecycle")), opened_at=_safe(report.get("opened_at")),
                            closed_at=_safe(report.get("closed_at")),
                            last_activity_at=_safe(report.get("last_activity_at")),
                            last_reporter_activity_at=_safe(report.get("last_reporter_activity_at")),
                            last_program_activity_at=_safe(report.get("last_program_activity_at")),
                            waiting_on=_safe(report.get("waiting_on")) or "unknown",
                            response_state=_safe(report.get("response_state")) or "unknown",
                            report_id=report_id)
            self.remember("report", report_id, "HackerOne report " + (external_id[-12:] or "unknown"),
                          " ".join(filter(None, ("HackerOne", _safe(report.get("state"), 80),
                                                _safe(report.get("severity"), 80),
                                                _safe(report.get("waiting_on"), 40),
                                                _safe(report.get("last_activity_at"), 80)))),
                          ["report", "HackerOne", _safe(report.get("state"), 80)])
            counts["reports"] += 1
        bc = platforms.get("bugcrowd", {}) if isinstance(platforms, dict) else {}
        for report in bc.get("submissions", []) if isinstance(bc, dict) else []:
            external_id = _safe(report.get("id"))
            if not external_id:
                continue
            report_id = "report-bc-" + hashlib.sha256(external_id.encode()).hexdigest()[:12]
            self.sync_platform_report(_safe(report.get("title")) or "Bugcrowd submission", platform="Bugcrowd",
                            severity=_safe(report.get("severity")) or "Unknown",
                            status=_safe(report.get("state")) or "open", external_id=external_id,
                            lifecycle=_safe(report.get("lifecycle")), opened_at=_safe(report.get("opened_at")),
                            closed_at=_safe(report.get("closed_at")),
                            last_activity_at=_safe(report.get("last_activity_at")),
                            waiting_on=_safe(report.get("waiting_on")) or "unknown",
                            response_state=_safe(report.get("response_state")) or "unknown",
                            report_id=report_id)
            safe_title = "Bugcrowd submission " + (external_id[-12:] or "unknown")
            safe_text = " ".join(filter(None, (
                "Bugcrowd", _safe(report.get("state"), 80), _safe(report.get("severity"), 80),
                "needs-action" if report.get("needs_action") is True else "",
                _safe(report.get("last_activity_at"), 80),
            )))
            self.remember("report", report_id, safe_title, safe_text,
                          ["report", "Bugcrowd", _safe(report.get("state"), 80)])
            counts["reports"] += 1
        return counts

    def export_library(self, destination: Path) -> Path:
        document = {"schema": "daybreak.bounty-library.v1", "created_at": _now(),
                    "engagements": self.list("engagements", limit=5000),
                    "scopes": self.list("scopes", limit=5000), "runs": self.list("runs", limit=5000),
                    "reports": self.list("reports", limit=5000), "integrations": list(INTEGRATIONS)}
        destination = Path(destination)
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_suffix(destination.suffix + ".tmp")
        temporary.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        os.chmod(temporary, 0o600)
        os.replace(temporary, destination)
        return destination

    def atlas_report(self, report_id: str) -> Path:
        report = self.get("reports", report_id)
        if not report:
            raise ValueError("Unknown report.")
        path = self.data_dir / f"bounty-{report_id}.json"
        row = {"path": report.get("report_path") or f"bounty/{report_id}.md", "title": report["title"],
               "detail": report["body"] or "Bounty report draft", "rule": "BOUNTY-SUBMISSION",
               "severity": report["severity"], "status": "In review" if report["status"] == "draft" else report["status"],
               "sourceId": report_id, "owner": report["platform"], "line": 1, "fileSize": len(report["body"].encode())}
        path.write_text(json.dumps([row], indent=2) + "\n", encoding="utf-8")
        os.chmod(path, 0o600)
        return path


def _json(value: object) -> None:
    print(json.dumps(value, indent=2, default=lambda item: item.__dict__))


def cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Daybreak BountySubmission shared backend")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status")
    sub.add_parser("integrations")
    sub.add_parser("sync-bugcrowd")
    sub.add_parser("sync-hackerone")
    p = sub.add_parser("add-engagement"); p.add_argument("platform"); p.add_argument("program"); p.add_argument("--handle", default=""); p.add_argument("--id", default="")
    p = sub.add_parser("add-scope"); p.add_argument("engagement_id"); p.add_argument("asset_type"); p.add_argument("asset"); p.add_argument("--out", action="store_true"); p.add_argument("--notes", default="")
    p = sub.add_parser("add-run"); p.add_argument("name"); p.add_argument("--engagement", default=""); p.add_argument("--target", default=""); p.add_argument("--engine", default=""); p.add_argument("--status", default="planned"); p.add_argument("--summary", default=""); p.add_argument("--receipt", default=""); p.add_argument("--id", default="")
    p = sub.add_parser("add-report"); p.add_argument("title"); p.add_argument("--engagement", default=""); p.add_argument("--platform", default=""); p.add_argument("--severity", default="Unknown"); p.add_argument("--status", default="draft"); p.add_argument("--external-id", default=""); p.add_argument("--body", default=""); p.add_argument("--report-path", default=""); p.add_argument("--id", default="")
    p = sub.add_parser("remember"); p.add_argument("kind"); p.add_argument("ref_id"); p.add_argument("title"); p.add_argument("text"); p.add_argument("--tags", default="")
    p = sub.add_parser("search"); p.add_argument("query"); p.add_argument("--limit", type=int, default=8)
    p = sub.add_parser("context-pack"); p.add_argument("query"); p.add_argument("--limit", type=int, default=8); p.add_argument("--characters", type=int, default=6000); p.add_argument("--known-versions", default="")
    p = sub.add_parser("memory-card"); p.add_argument("id"); p.add_argument("--characters", type=int, default=2400)
    sub.add_parser("rebuild-memory")
    p = sub.add_parser("export-library"); p.add_argument("path", type=Path)
    p = sub.add_parser("list"); p.add_argument("table", choices=("engagements", "scopes", "runs", "reports", "memories", "events")); p.add_argument("--limit", type=int, default=100)
    args = parser.parse_args(argv)
    store = BountyStore()
    if args.command == "status": _json(store.stats())
    elif args.command == "integrations": _json(INTEGRATIONS)
    elif args.command == "sync-bugcrowd":
        from kvmctf_lab import BugcrowdClient
        from secure_store import save_platform_snapshot
        submissions = BugcrowdClient().submissions()
        vault_ref = save_platform_snapshot("bugcrowd", {
            "schema": "daybreak.bugcrowd-snapshot.v1",
            "submissions": submissions,
        })
        counts = store.ingest_platform_snapshot({
            "schema": "daybreak.program-snapshot.v1",
            "platforms": {"bugcrowd": {"submissions": submissions, "vault_ref": vault_ref}},
        })
        _json({"platform": "bugcrowd", "submissions": len(submissions),
               "vault_ref": vault_ref, "counts": counts})
    elif args.command == "sync-hackerone":
        from kvmctf_lab import HackerOneClient
        from secure_store import save_platform_snapshot
        client = HackerOneClient()
        reports, programs = client.reports(), client.programs()
        vault_ref = save_platform_snapshot("hackerone", {
            "schema": "daybreak.hackerone-snapshot.v1",
            "reports": reports,
            "programs": programs,
        })
        counts = store.ingest_platform_snapshot({
            "schema": "daybreak.program-snapshot.v1",
            "platforms": {"hackerone": {"reports": reports, "programs": programs,
                                          "vault_ref": vault_ref}},
        })
        _json({"platform": "hackerone", "reports": len(reports), "programs": len(programs),
               "vault_ref": vault_ref, "counts": counts})
    elif args.command == "add-engagement": _json({"id": store.add_engagement(args.platform, args.program, handle=args.handle, engagement_id=args.id or None)})
    elif args.command == "add-scope": _json({"id": store.add_scope(args.engagement_id, args.asset_type, args.asset, in_scope=not args.out, notes=args.notes)})
    elif args.command == "add-run": _json({"id": store.add_run(args.name, engagement_id=args.engagement, target=args.target, engine=args.engine, status=args.status, summary=args.summary, receipt_path=args.receipt, run_id=args.id or None)})
    elif args.command == "add-report": _json({"id": store.add_report(args.title, engagement_id=args.engagement, platform=args.platform, severity=args.severity, status=args.status, external_id=args.external_id, body=args.body, report_path=args.report_path, report_id=args.id or None)})
    elif args.command == "remember": _json({"id": store.remember(args.kind, args.ref_id, args.title, args.text, [tag.strip() for tag in args.tags.split(",") if tag.strip()])})
    elif args.command == "search": _json(store.search(args.query, limit=args.limit))
    elif args.command == "context-pack": _json(store.context_pack(
        args.query, limit=args.limit, char_budget=args.characters,
        known_versions=[value.strip() for value in args.known_versions.split(",") if value.strip()],
    ))
    elif args.command == "memory-card": _json(store.expand_memory(args.id, char_budget=args.characters))
    elif args.command == "rebuild-memory": _json({"indexed": store.rebuild_index()})
    elif args.command == "export-library": _json({"path": str(store.export_library(args.path))})
    elif args.command == "list": _json(store.list(args.table, limit=args.limit))
    return 0


if __name__ == "__main__":
    raise SystemExit(cli())
