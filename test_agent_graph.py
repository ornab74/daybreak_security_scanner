from pathlib import Path

from agent_graph import AgentGraphConfig, RepositoryContextBuilder, SecurityAgentGraph
from agent_models import (
    EdgeCandidate,
    EdgeDossier,
    EvidenceItem,
    FalsificationReport,
    PatchArchitecture,
    PatchBundle,
    PatchOption,
    PatchReview,
    RemediationDecision,
    ReproductionPlan,
    SecurityTest,
    SecurityTestPlan,
    SpecialistReport,
    FlowStep,
    FilePatch,
)
from agent_prompts import AGENT_PROMPTS, SHARED_SECURITY_AGENT_CONTRACT


IMAGE = "registry.example/daybreak-agent@sha256:" + "a" * 64


def edge() -> EdgeCandidate:
    return EdgeCandidate(
        edge_id="EDGE-001",
        title="canonical form used after authorization differs",
        weakness_family="authorization",
        source_subsystem="request",
        destination_subsystem="resource",
        representation_transition="raw identifier -> canonical identifier",
        trust_transition="authenticated user -> protected object",
        authority_transition="tenant member -> resource mutation",
        state_transition="lookup -> mutate",
        files=["appcore.py"],
        symbols=["normalize"],
        call_chain=["normalize"],
        security_invariant="authorization and mutation use the same canonical resource identity",
        failure_mechanism="candidate identifier can change after the decision",
        attacker_precondition="authenticated low-privilege user",
        reachability="local test path",
        required_privileges="ordinary user",
        required_configuration="default",
        likely_impact="cross-resource mutation if confirmed",
        severity="high",
        confidence=0.91,
        evidence=[EvidenceItem(statement="normalization occurs at the boundary", files=["appcore.py"], confidence=0.9)],
        counterevidence=[],
        why_scanners_miss_it="requires comparing two semantic representations",
        recommended_specialist="trust_graph",
        minimum_confirmation_evidence=["prove different resource identity at use"],
        safe_reproduction_concept="local sentinel resource identifiers",
        chromatic_l0="security:authorization",
        chromatic_l1="authorization:identity",
        chromatic_l2="appcore.py",
        chromatic_l3="EDGE-001:normalize",
    )


class FakeRunner:
    def run_security_agent(self, *, agent, task, context, schema, effort="high"):
        e = edge()
        if agent == "edge_finder":
            return EdgeDossier(
                repository_summary="tiny repository",
                security_invariants=[e.security_invariant],
                candidates=[e],
                top_edge_ids=[e.edge_id],
                strange_edge_ids=[e.edge_id],
            )
        if agent == "trust_graph":
            return SpecialistReport(
                edge_id=e.edge_id,
                specialist="trust_graph",
                verdict="ready-for-safe-reproduction",
                confidence=0.93,
                source_control="authenticated attacker",
                sink_class="authorization decision",
                exact_sensitive_argument="resource identifier",
                trust_boundary="tenant -> resource",
                canonicalization_sequence=["raw", "normalized"],
                flow=[FlowStep(position=0, symbol="normalize", path="appcore.py", transformation="strip")],
                evidence=e.evidence,
                counterevidence=[],
                security_invariant=e.security_invariant,
                minimum_safe_reproduction_condition="sentinel IDs must resolve identically before and after authorization",
                residual_unknowns=[],
            )
        if agent == "falsifier":
            return FalsificationReport(
                edge_id=e.edge_id,
                survives=True,
                confidence_after_falsification=0.9,
                strongest_refutation="no independent guard was found in supplied context",
                guards_checked=["call-site guard"],
                alternate_paths_checked=["direct path"],
                disconfirming_evidence=[],
                remaining_failure_mechanism=e.failure_mechanism,
                required_next_evidence=["isolated sentinel reproduction"],
            )
        if agent == "reproduction_designer":
            return ReproductionPlan(
                edge_id=e.edge_id,
                objective="prove canonical resource identity stays stable",
                security_invariant=e.security_invariant,
                fixture_design="local sentinel-only fixture",
                argv=["python", "-m", "py_compile", "appcore.py"],
                expected_exit_codes=[0],
                success_oracle="sentinel assertions pass",
                negative_control="ordinary identifier remains accepted",
                why_this_is_minimal="no network or external target is required",
            )
        if agent == "patch_architect":
            return PatchArchitecture(
                edge_id=e.edge_id,
                current_invariant_failure="representation may drift",
                desired_invariant=e.security_invariant,
                root_cause="normalization is not explicit at the boundary",
                why_existing_control_failed="callers rely on implicit representation",
                options=[
                    PatchOption(name="minimal", summary="normalize once", files=["appcore.py"], security_completeness="good", regression_risk="low", compatibility_risk="low", maintenance_cost="low"),
                    PatchOption(name="structural", summary="typed identifier", files=["appcore.py"], security_completeness="strong", regression_risk="medium", compatibility_risk="medium", maintenance_cost="medium"),
                    PatchOption(name="defense-in-depth", summary="normalize plus invariant assertion", files=["appcore.py"], security_completeness="strong", regression_risk="low", compatibility_risk="low", maintenance_cost="medium"),
                ],
                recommended_option="minimal",
                implementation_constraints=["preserve function name"],
                regression_tests=["compile and sentinel test"],
                negative_controls=["ordinary value"],
                compatibility_notes=["string return remains string"],
            )
        if agent == "patch_implementer":
            return PatchBundle(
                edge_id=e.edge_id,
                generation=1,
                patches=[FilePatch(
                    target_path="appcore.py",
                    unified_diff=(
                        "--- a/appcore.py\n"
                        "+++ b/appcore.py\n"
                        "@@ -1,2 +1,2 @@\n"
                        " def normalize(value):\n"
                        "-    return value\n"
                        "+    return value.strip()\n"
                    ),
                    invariant_restored=e.security_invariant,
                )],
                rationale="make the canonical representation explicit",
                security_properties_preserved=["API name", "string return"],
                known_residual_risk=[],
            )
        if agent == "patch_reviewer":
            return PatchReview(
                edge_id=e.edge_id,
                generation=1,
                verdict="patch-accept",
                root_cause_addressed=True,
                bypasses=[],
                alternate_paths=["direct caller"],
                new_security_risks=[],
                regression_risks=[],
                counterexample_tests=["whitespace and normal values"],
                summary="patch is narrow and coherent",
            )
        if agent == "test_designer":
            return SecurityTestPlan(
                edge_id=e.edge_id,
                invariant_predicate=e.security_invariant,
                tests=[SecurityTest(
                    test_id="compile",
                    invariant=e.security_invariant,
                    test_type="integration",
                    argv=["python", "-m", "py_compile", "appcore.py"],
                    expected_exit_codes=[0],
                    oracle="command exits zero",
                    negative_control="normal value",
                    sandbox_required=True,
                    max_seconds=30,
                )],
                coverage_notes="bounded sentinel test",
            )
        if agent == "remediation_orchestrator":
            return RemediationDecision(
                edge_id=e.edge_id,
                generation=1,
                decision="remediated",
                rationale="independent review and isolated receipt converge",
                evidence_convergence=["patch review accepted", "sandbox validation observed"],
                residual_risk=[],
                reopen_conditions=["normalization behavior changes"],
                next_patch_guidance=[],
            )
        raise AssertionError(agent)


class FakeValidator:
    def run(self, job, source_dir):
        return {
            "outcome": "reproduced",
            "exit_code": 0,
            "receipt_sha256": "b" * 64,
            "source_digest": job.source_digest,
            "node_id": "fake-gvisor",
        }


def test_prompt_registry_contains_all_security_layers():
    expected = {
        "edge_finder", "trust_graph", "identity_authority", "parser_differential",
        "temporal", "native_memory", "supply_chain", "infrastructure",
        "network_protocol", "cryptographic", "falsifier", "reproduction_designer",
        "patch_architect", "patch_implementer", "patch_reviewer", "test_designer",
        "remediation_orchestrator",
    }
    assert expected.issubset(AGENT_PROMPTS)
    assert "Prefer falsification to confirmation" in SHARED_SECURITY_AGENT_CONTRACT


def test_context_builder_excludes_env_and_bounds_context(tmp_path):
    (tmp_path / "auth.py").write_text("def authorize(user, obj):\n    return user.id == obj.owner_id\n", encoding="utf-8")
    (tmp_path / ".env").write_text("TOKEN=secret\n", encoding="utf-8")
    ctx = RepositoryContextBuilder(tmp_path, AgentGraphConfig(max_context_chars=20_000)).broad()
    paths = [item["path"] for item in ctx["files"]]
    assert "auth.py" in paths
    assert ".env" not in paths
    assert ctx["context_chars"] <= 20_000


def test_full_discovery_routes_specialist_falsifier_and_reproduction(tmp_path):
    (tmp_path / "appcore.py").write_text("def normalize(value):\n    return value\n", encoding="utf-8")
    graph = SecurityAgentGraph(tmp_path, FakeRunner(), config=AgentGraphConfig(max_edges=1, max_context_chars=20_000))
    result = graph.discover("find critical compositional edges")
    assert result.cases[0].specialist_report.specialist == "trust_graph"
    assert result.cases[0].falsification.survives is True
    assert result.cases[0].reproduction is not None


def test_remediation_patches_temp_copy_validates_and_converges_without_mutating_original(tmp_path):
    original = "def normalize(value):\n    return value\n"
    (tmp_path / "appcore.py").write_text(original, encoding="utf-8")
    graph = SecurityAgentGraph(tmp_path, FakeRunner(), config=AgentGraphConfig(max_edges=1, max_context_chars=20_000))
    discovery = graph.discover("find critical compositional edges")
    case_file = graph.remediate(
        discovery,
        "EDGE-001",
        validation_backend=FakeValidator(),
        validation_image=IMAGE,
        apply_final=False,
    )
    assert case_file.final_status == "remediated"
    assert case_file.generations[0].observations[0].node_id == "fake-gvisor"
    assert case_file.generations[0].patched_source_digest != case_file.original_source_digest
    assert (tmp_path / "appcore.py").read_text(encoding="utf-8") == original
