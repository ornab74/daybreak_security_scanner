from __future__ import annotations

"""Stateful multi-agent security discovery and remediation graph for Daybreak.

The graph is deliberately evidence-separated:
Edge Finder -> specialist -> independent falsifier -> safe reproduction design.
Remediation is a separate chain:
patch architect -> implementer -> adversarial reviewer -> test designer -> isolated validator
-> retest/repatch orchestrator.

No repository code is executed by discovery. Remediation tests execute only through a supplied
Daybreak gVisor validation backend.
"""

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
from typing import Any, Mapping, Protocol, Type

from pydantic import BaseModel

from agent_models import (
    AgentCase,
    DiscoveryRun,
    EdgeCandidate,
    EdgeDossier,
    FalsificationReport,
    FilePatch,
    PatchArchitecture,
    PatchBundle,
    PatchGeneration,
    PatchReview,
    RemediationCaseFile,
    RemediationDecision,
    ReproductionPlan,
    SecurityTestPlan,
    SpecialistReport,
    ValidationObservation,
)
from agent_prompts import agent_prompt
from poc_lab import (
    IGNORE_DIRS,
    IGNORE_FILES,
    MAX_BUNDLE_BYTES,
    MAX_BUNDLE_FILES,
    MAX_SINGLE_FILE_BYTES,
    SandboxPolicy,
    canonical_source_digest,
    create_job,
)
from source_review import SOURCE_EXTENSIONS, validate_unified_diff


SECURITY_PATH_WORDS = (
    "auth", "security", "session", "token", "permission", "policy", "crypto", "tls", "http",
    "route", "api", "upload", "archive", "path", "file", "process", "command", "shell", "exec",
    "query", "sql", "database", "cache", "queue", "worker", "webhook", "serialize", "parser",
    "container", "docker", "kubernetes", "terraform", "workflow", "ci", "deploy", "release",
    "sign", "secret", "credential", "proxy", "middleware", "gateway",
)
CONTEXT_EXTENSIONS = SOURCE_EXTENSIONS | {
    ".tf", ".hcl", ".dockerfile", ".md", ".txt", ".ini", ".cfg", ".conf", ".properties",
}
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


class StructuredAgentRunner(Protocol):
    def run_security_agent(
        self,
        *,
        agent: str,
        task: str,
        context: dict[str, Any],
        schema: Type[BaseModel],
        effort: str = "high",
    ) -> BaseModel: ...


class ValidationBackend(Protocol):
    def run(self, job, source_dir: Path): ...


@dataclass(frozen=True)
class AgentGraphConfig:
    max_edges: int = 6
    max_context_chars: int = 120_000
    max_file_chars: int = 14_000
    max_focused_chars: int = 80_000
    reproduction_confidence: float = 0.78
    max_patch_generations: int = 3
    max_validation_tests: int = 8

    def validate(self) -> "AgentGraphConfig":
        if not 1 <= self.max_edges <= 12:
            raise ValueError("max_edges must be 1..12")
        if not 20_000 <= self.max_context_chars <= 300_000:
            raise ValueError("max_context_chars must be 20k..300k")
        if not 1 <= self.max_patch_generations <= 3:
            raise ValueError("max_patch_generations must be 1..3")
        return self


class RepositoryContextBuilder:
    def __init__(self, root: Path, config: AgentGraphConfig):
        self.root = root.expanduser().resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("agent graph root must be a directory")
        self.config = config.validate()

    @staticmethod
    def _eligible(path: Path) -> bool:
        suffix = path.suffix.lower()
        return suffix in CONTEXT_EXTENSIONS or path.name.lower() in {
            "dockerfile", "makefile", "gemfile", "rakefile", "procfile",
        }

    @staticmethod
    def _priority(relative: str) -> tuple[int, int, str]:
        lowered = relative.lower()
        score = sum(3 for word in SECURITY_PATH_WORDS if word in lowered)
        if lowered.startswith((".github/", "infra/", "deploy/", "ops/", "config/")):
            score += 4
        if "/test" in lowered or lowered.startswith(("test", "tests/")):
            score -= 2
        depth = relative.count("/")
        return (-score, depth, relative)

    def files(self) -> list[str]:
        result: list[str] = []
        for current, dirs, names in os.walk(self.root, topdown=True, followlinks=False):
            current_path = Path(current)
            dirs[:] = sorted(
                name for name in dirs
                if name not in IGNORE_DIRS and not (current_path / name).is_symlink()
            )
            for name in sorted(names):
                path = current_path / name
                if (
                    name in IGNORE_FILES or name.startswith(".env.") or path.is_symlink()
                    or not path.is_file() or not self._eligible(path)
                ):
                    continue
                try:
                    if path.stat().st_size > min(MAX_SINGLE_FILE_BYTES, 512_000):
                        continue
                except OSError:
                    continue
                result.append(path.relative_to(self.root).as_posix())
        return sorted(result, key=self._priority)

    def _read_excerpt(self, relative: str, max_chars: int) -> str:
        path = (self.root / relative).resolve(strict=True)
        try:
            path.relative_to(self.root)
        except ValueError as exc:
            raise ValueError("context path escaped repository root") from exc
        if path.is_symlink() or not path.is_file():
            return ""
        raw = path.read_bytes()[: max_chars * 2]
        if b"\x00" in raw:
            return ""
        text = raw.decode("utf-8", errors="replace")
        return text[:max_chars]

    def broad(self) -> dict[str, Any]:
        selected = []
        used = 0
        all_files = self.files()
        for relative in all_files:
            if used >= self.config.max_context_chars:
                break
            excerpt = self._read_excerpt(relative, self.config.max_file_chars)
            if not excerpt:
                continue
            remaining = self.config.max_context_chars - used
            excerpt = excerpt[:remaining]
            selected.append({"path": relative, "excerpt": excerpt})
            used += len(excerpt)
        return {
            "repository_digest": canonical_source_digest(self.root),
            "file_count": len(all_files),
            "files": selected,
            "truncated": len(selected) < len(all_files),
            "context_chars": used,
        }

    def focused(self, paths: list[str], *, extra_security_files: int = 8) -> dict[str, Any]:
        ordered: list[str] = []
        seen: set[str] = set()
        for value in paths:
            value = str(value).replace("\\", "/").lstrip("./")
            if value and value not in seen and (self.root / value).is_file():
                ordered.append(value)
                seen.add(value)
        base_count = len(ordered)
        for value in self.files():
            if len(ordered) >= base_count + extra_security_files:
                break
            if value not in seen:
                ordered.append(value)
                seen.add(value)

        files = []
        used = 0
        for relative in ordered:
            if used >= self.config.max_focused_chars:
                break
            excerpt = self._read_excerpt(relative, self.config.max_file_chars)
            remaining = self.config.max_focused_chars - used
            excerpt = excerpt[:remaining]
            if excerpt:
                files.append({"path": relative, "excerpt": excerpt})
                used += len(excerpt)
        return {
            "repository_digest": canonical_source_digest(self.root),
            "files": files,
            "context_chars": used,
        }


def _edge_fingerprint(edge: EdgeCandidate) -> str:
    material = edge.model_dump_json(exclude_none=True).encode("utf-8")
    return hashlib.sha256(material).hexdigest()[:20]


def _edge_as_finding(edge: EdgeCandidate) -> dict[str, Any]:
    evidence = "; ".join(item.statement for item in edge.evidence[:6])
    return {
        "fingerprint": _edge_fingerprint(edge),
        "rule_id": f"AGENT-{edge.edge_id}"[:96],
        "engine": edge.weakness_family[:64] or "agent-edge",
        "severity": edge.severity,
        "confidence": edge.confidence,
        "path": edge.files[0] if edge.files else "",
        "line": 0,
        "title": edge.title,
        "evidence": evidence or edge.failure_mechanism,
        "guidance": edge.security_invariant,
    }


def _safe_copy_repository(source: Path, destination: Path) -> None:
    source = source.resolve(strict=True)
    destination.mkdir(parents=True, exist_ok=True)
    count = total = 0
    for current, dirs, names in os.walk(source, topdown=True, followlinks=False):
        current_path = Path(current)
        dirs[:] = sorted(
            name for name in dirs
            if name not in IGNORE_DIRS and not (current_path / name).is_symlink()
        )
        for name in sorted(names):
            path = current_path / name
            if (
                name in IGNORE_FILES or name.startswith(".env.") or path.is_symlink()
                or not path.is_file()
            ):
                continue
            size = path.stat().st_size
            if size > MAX_SINGLE_FILE_BYTES:
                continue
            count += 1
            total += size
            if count > MAX_BUNDLE_FILES or total > MAX_BUNDLE_BYTES:
                raise ValueError("patch workspace exceeds Daybreak source safety limits")
            relative = path.relative_to(source)
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)


def _apply_unified_diff(root: Path, patch: FilePatch) -> None:
    ok, reason = validate_unified_diff(patch.unified_diff, patch.target_path)
    if not ok:
        raise ValueError(f"unsafe or malformed patch for {patch.target_path}: {reason}")

    target = (root / patch.target_path).resolve(strict=True)
    try:
        target.relative_to(root.resolve())
    except ValueError as exc:
        raise ValueError("patch target escaped workspace") from exc
    if target.is_symlink() or not target.is_file():
        raise ValueError("patch target must be an existing regular non-symlink file")

    original = target.read_text(encoding="utf-8")
    original_newline = original.endswith("\n")
    source_lines = original.splitlines()
    diff_lines = patch.unified_diff.splitlines()

    hunk_indexes = [i for i, line in enumerate(diff_lines) if line.startswith("@@ ")]
    if not hunk_indexes:
        raise ValueError("patch contains no unified-diff hunks")

    output: list[str] = []
    cursor = 0
    for ordinal, start in enumerate(hunk_indexes):
        header = diff_lines[start]
        match = HUNK_RE.match(header)
        if not match:
            raise ValueError(f"invalid hunk header: {header!r}")
        old_start = int(match.group(1))
        target_index = max(0, old_start - 1)
        if target_index < cursor:
            raise ValueError("overlapping or out-of-order patch hunks")
        output.extend(source_lines[cursor:target_index])
        source_index = target_index
        end = hunk_indexes[ordinal + 1] if ordinal + 1 < len(hunk_indexes) else len(diff_lines)
        for line in diff_lines[start + 1:end]:
            if line.startswith("\\ No newline at end of file"):
                continue
            if not line:
                prefix, body = " ", ""
            else:
                prefix, body = line[0], line[1:]
            if prefix == " ":
                if source_index >= len(source_lines) or source_lines[source_index] != body:
                    raise ValueError("patch context does not match current source")
                output.append(source_lines[source_index])
                source_index += 1
            elif prefix == "-":
                if source_index >= len(source_lines) or source_lines[source_index] != body:
                    raise ValueError("patch removal does not match current source")
                source_index += 1
            elif prefix == "+":
                output.append(body)
            else:
                raise ValueError(f"unsupported line in unified diff: {line!r}")
        cursor = source_index
    output.extend(source_lines[cursor:])
    rendered = "\n".join(output) + ("\n" if original_newline else "")
    target.write_text(rendered, encoding="utf-8")


def _receipt_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    if hasattr(value, "to_dict"):
        return dict(value.to_dict())
    raise TypeError("validation backend returned unsupported receipt type")


class SecurityAgentGraph:
    def __init__(
        self,
        root: Path,
        runner: StructuredAgentRunner,
        *,
        config: AgentGraphConfig | None = None,
    ):
        self.root = root.expanduser().resolve(strict=True)
        self.runner = runner
        self.config = (config or AgentGraphConfig()).validate()
        self.context = RepositoryContextBuilder(self.root, self.config)

    def _run(self, agent: str, task: str, context: dict[str, Any], schema: Type[BaseModel]):
        instructions, prompt = agent_prompt(agent, task=task, context=context)
        # The runner receives the already-constructed fixed prompt as data. DaybreakClient's
        # adapter intentionally ignores arbitrary caller instructions and uses these exact values.
        return self.runner.run_security_agent(
            agent=agent,
            task=prompt,
            context={"_developer_instructions": instructions},
            schema=schema,
            effort="high",
        )

    def discover(self, task: str) -> DiscoveryRun:
        broad = self.context.broad()
        dossier: EdgeDossier = self._run(
            "edge_finder",
            task,
            {"task": task, "repository": broad},
            EdgeDossier,
        )
        cases: list[AgentCase] = []
        for edge in dossier.candidates[: self.config.max_edges]:
            focused = self.context.focused(edge.files)
            specialist: SpecialistReport = self._run(
                edge.recommended_specialist,
                f"Investigate {edge.edge_id}: {edge.title}",
                {"edge": edge.model_dump(), "repository": focused},
                SpecialistReport,
            )
            falsification: FalsificationReport = self._run(
                "falsifier",
                f"Attempt to falsify {edge.edge_id}",
                {
                    "edge": edge.model_dump(),
                    "specialist_report": specialist.model_dump(),
                    "repository": focused,
                },
                FalsificationReport,
            )
            reproduction = None
            if (
                falsification.survives
                and falsification.confidence_after_falsification >= self.config.reproduction_confidence
                and specialist.verdict in {"high-confidence-candidate", "ready-for-safe-reproduction"}
            ):
                reproduction = self._run(
                    "reproduction_designer",
                    f"Design a safe local reproduction for {edge.edge_id}",
                    {
                        "edge": edge.model_dump(),
                        "specialist_report": specialist.model_dump(),
                        "falsification": falsification.model_dump(),
                        "repository": focused,
                    },
                    ReproductionPlan,
                )
            cases.append(
                AgentCase(
                    edge=edge,
                    specialist_report=specialist,
                    falsification=falsification,
                    reproduction=reproduction,
                )
            )

        run_material = json.dumps(
            {"digest": broad["repository_digest"], "task": task, "dossier": dossier.model_dump()},
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        run_id = "edge-" + hashlib.sha256(run_material).hexdigest()[:20]
        return DiscoveryRun(
            run_id=run_id,
            repository_digest=broad["repository_digest"],
            dossier=dossier,
            cases=cases,
        )

    def remediate(
        self,
        discovery: DiscoveryRun,
        edge_id: str,
        *,
        validation_backend: ValidationBackend | None = None,
        validation_image: str | None = None,
        apply_final: bool = False,
    ) -> RemediationCaseFile:
        case = next((item for item in discovery.cases if item.edge.edge_id == edge_id), None)
        if case is None:
            raise ValueError(f"edge {edge_id!r} is not part of discovery run")
        if not case.falsification.survives:
            raise ValueError("refusing remediation for a hypothesis rejected by the falsifier")
        if case.reproduction is None:
            raise ValueError("refusing automatic remediation before a safe reproduction contract exists")
        if validation_backend is not None and not validation_image:
            raise ValueError("validation_image is required when a validation backend is supplied")

        original_digest = canonical_source_digest(self.root)
        generations: list[PatchGeneration] = []
        final_status = "inconclusive"
        final_digest = original_digest
        touched_paths: set[str] = set()

        with tempfile.TemporaryDirectory(prefix="daybreak-agent-remediation-") as temp:
            workspace = Path(temp) / "source"
            _safe_copy_repository(self.root, workspace)

            for generation in range(1, self.config.max_patch_generations + 1):
                focused = RepositoryContextBuilder(workspace, self.config).focused(case.edge.files)
                prior = [item.model_dump() for item in generations]

                architecture: PatchArchitecture = self._run(
                    "patch_architect",
                    f"Design remediation generation P{generation} for {edge_id}",
                    {
                        "case": case.model_dump(),
                        "prior_generations": prior,
                        "repository": focused,
                    },
                    PatchArchitecture,
                )
                patch: PatchBundle = self._run(
                    "patch_implementer",
                    f"Implement remediation generation P{generation} for {edge_id}",
                    {
                        "case": case.model_dump(),
                        "architecture": architecture.model_dump(),
                        "generation": generation,
                        "prior_generations": prior,
                        "repository": focused,
                    },
                    PatchBundle,
                )
                if patch.generation != generation:
                    patch = patch.model_copy(update={"generation": generation})

                for file_patch in patch.patches:
                    ok, reason = validate_unified_diff(file_patch.unified_diff, file_patch.target_path)
                    if not ok:
                        raise ValueError(f"agent patch rejected before application: {reason}")

                review: PatchReview = self._run(
                    "patch_reviewer",
                    f"Adversarially review P{generation} for {edge_id}",
                    {
                        "case": case.model_dump(),
                        "architecture": architecture.model_dump(),
                        "patch": patch.model_dump(),
                        "repository": focused,
                    },
                    PatchReview,
                )
                if review.generation != generation:
                    review = review.model_copy(update={"generation": generation})

                test_plan: SecurityTestPlan = self._run(
                    "test_designer",
                    f"Design security tests for P{generation} of {edge_id}",
                    {
                        "case": case.model_dump(),
                        "architecture": architecture.model_dump(),
                        "patch": patch.model_dump(),
                        "review": review.model_dump(),
                    },
                    SecurityTestPlan,
                )

                observations: list[ValidationObservation] = []
                patched_digest = canonical_source_digest(workspace)

                if review.verdict != "patch-requires-revision":
                    for file_patch in patch.patches:
                        _apply_unified_diff(workspace, file_patch)
                        touched_paths.add(file_patch.target_path)
                    patched_digest = canonical_source_digest(workspace)

                    if validation_backend is not None and validation_image:
                        for test in test_plan.tests[: self.config.max_validation_tests]:
                            if not test.sandbox_required or not test.argv:
                                observations.append(
                                    ValidationObservation(
                                        test_id=test.test_id,
                                        outcome="skipped",
                                        source_digest=patched_digest,
                                        notes="non-sandbox or commandless test remains a review/static obligation",
                                    )
                                )
                                continue
                            finding = _edge_as_finding(case.edge)
                            policy = SandboxPolicy(timeout_seconds=test.max_seconds)
                            job = create_job(
                                finding,
                                workspace,
                                image=validation_image,
                                argv=test.argv,
                                expected_exit_codes=tuple(test.expected_exit_codes or [0]),
                                policy=policy,
                                purpose=f"Daybreak agent security validation: {test.test_id}",
                            )
                            try:
                                receipt = _receipt_dict(validation_backend.run(job, workspace))
                                observations.append(
                                    ValidationObservation(
                                        test_id=test.test_id,
                                        outcome=str(receipt.get("outcome") or "error"),
                                        exit_code=receipt.get("exit_code"),
                                        receipt_sha256=str(receipt.get("receipt_sha256") or ""),
                                        source_digest=str(receipt.get("source_digest") or patched_digest),
                                        node_id=str(receipt.get("node_id") or ""),
                                        notes="isolated Daybreak validation receipt",
                                    )
                                )
                            except Exception as exc:
                                observations.append(
                                    ValidationObservation(
                                        test_id=test.test_id,
                                        outcome="error",
                                        source_digest=patched_digest,
                                        notes=f"{type(exc).__name__}: {exc}"[:1000],
                                    )
                                )
                    else:
                        for test in test_plan.tests[: self.config.max_validation_tests]:
                            observations.append(
                                ValidationObservation(
                                    test_id=test.test_id,
                                    outcome="skipped",
                                    source_digest=patched_digest,
                                    notes="no validation backend configured; execution intentionally not performed",
                                )
                            )

                generation_record = PatchGeneration(
                    generation=generation,
                    architecture=architecture,
                    patch=patch,
                    review=review,
                    test_plan=test_plan,
                    observations=observations,
                    patched_source_digest=patched_digest,
                )

                decision: RemediationDecision = self._run(
                    "remediation_orchestrator",
                    f"Judge remediation generation P{generation} for {edge_id}",
                    {
                        "case": case.model_dump(),
                        "current_generation": generation_record.model_dump(),
                        "prior_generations": prior,
                        "validation_backend_configured": validation_backend is not None,
                    },
                    RemediationDecision,
                )
                if decision.generation != generation:
                    decision = decision.model_copy(update={"generation": generation})

                executed = [item for item in observations if item.outcome != "skipped"]
                failed_validation = any(item.outcome in {"timeout", "error"} for item in executed)
                if decision.decision in {"remediated", "remediated-with-residual-risk"}:
                    if validation_backend is None or not executed:
                        decision = decision.model_copy(update={
                            "decision": "inconclusive",
                            "rationale": decision.rationale + " Program gate: no isolated validation receipt was observed, so remediation cannot be certified.",
                            "residual_risk": [*decision.residual_risk, "isolated post-patch validation not observed"],
                        })
                    elif failed_validation:
                        decision = decision.model_copy(update={
                            "decision": "repatch-required",
                            "rationale": decision.rationale + " Program gate: one or more isolated validation jobs timed out or errored.",
                            "next_patch_guidance": [*decision.next_patch_guidance, "resolve failing validation evidence before convergence"],
                        })
                generation_record = generation_record.model_copy(update={"decision": decision})
                generations.append(generation_record)

                if decision.decision in {"remediated", "remediated-with-residual-risk"}:
                    final_status = decision.decision
                    final_digest = patched_digest
                    break
                if decision.decision not in {"repatch-required", "patch-regressed-functionality"}:
                    final_status = decision.decision
                    final_digest = patched_digest
                    break
                final_digest = patched_digest
            else:
                final_status = "inconclusive"

            if apply_final and final_status in {"remediated", "remediated-with-residual-risk"}:
                if canonical_source_digest(self.root) != original_digest:
                    raise RuntimeError("repository changed during remediation; refusing final write")
                for relative in sorted(touched_paths):
                    source = (workspace / relative).resolve(strict=True)
                    destination = (self.root / relative).resolve(strict=True)
                    source.relative_to(workspace.resolve())
                    destination.relative_to(self.root.resolve())
                    if destination.is_symlink() or not destination.is_file():
                        raise RuntimeError(f"refusing final write to unsafe target {relative}")
                    temporary = destination.with_name(destination.name + ".daybreak.tmp")
                    shutil.copy2(source, temporary)
                    os.replace(temporary, destination)
                final_digest = canonical_source_digest(self.root)

        return RemediationCaseFile(
            run_id=discovery.run_id,
            edge_id=edge_id,
            original_source_digest=original_digest,
            generations=generations,
            final_status=final_status,
            final_source_digest=final_digest,
        )
