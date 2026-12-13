import unittest
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from main import (
    OrchestraModelSeat,
    OrchestraConfig,
    OrchestraRunner,
    orchestra_bounded_context,
    orchestra_gradient_ratings,
    orchestra_robot_feedback,
    orchestra_rgb_profile,
    kvm_static_pressure_receipt,
    kvm_proof_ladder,
)


class _FakeStream:
    def __init__(self, text):
        midpoint = max(1, len(text) // 2)
        self.events = [
            SimpleNamespace(type="response.output_text.delta", delta=text[:midpoint]),
            SimpleNamespace(type="response.output_text.delta", delta=text[midpoint:]),
            SimpleNamespace(type="response.completed"),
        ]
        self.closed = False

    def __iter__(self):
        return iter(self.events)

    def close(self):
        self.closed = True


class _FakeResponses:
    def __init__(self):
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        n = len(self.calls)
        outputs = [
            "EVIDENCE pinned config\nINFERENCE path\nUNKNOWN reachability\nNEXT CHECK reproduce",
            "EVIDENCE no crash\nREJECT unsupported impact\nUNKNOWN host effect\nNEXT CHECK falsify",
            "EVIDENCE config only\nINFERENCE candidate\nUNKNOWN runtime\nNEXT CHECK defer",
        ]
        return _FakeStream(outputs[(n - 1) % len(outputs)])


class _FakeOpenAI:
    instance = None

    def __init__(self, **_kwargs):
        self.responses = _FakeResponses()
        _FakeOpenAI.instance = self

    def close(self):
        pass


class _FakeHttp:
    def close(self):
        pass


class OrchestraTests(unittest.TestCase):
    def test_custom_models_and_thinking_levels_are_validated(self):
        config = OrchestraConfig(
            OrchestraModelSeat("Scout", "gpt-6.3-astra", "medium"),
            OrchestraModelSeat("Challenger", "gpt-5.6-sol", "high"),
            "Map an authorized KVM validation plan with explicit stop conditions.",
        ).validate()
        self.assertEqual(config.scout.model, "gpt-6.3-astra")
        with self.assertRaises(ValueError):
            OrchestraModelSeat("Scout", "bad model", "medium").validate()

    def test_context_is_bounded_and_does_not_open_path(self):
        context = orchestra_bounded_context(
            {"id": "DB-1", "path": "/does/not/get/opened", "detail": "x" * 50_000,
             "claims": [{"kind": "Receipt", "note": "bounded"}] * 100},
            {"name": "KVM mission"},
        )
        self.assertLessEqual(len(context), 24_000)
        self.assertIn("/does/not/get/opened", context)

    @patch("http_transport.build_httpx_client", return_value=_FakeHttp())
    @patch("openai.OpenAI", _FakeOpenAI)
    def test_three_turn_exchange_uses_exact_models_and_never_promotes(self, _http):
        config = OrchestraConfig(
            OrchestraModelSeat("Scout", "gpt-6.3-astra", "medium"),
            OrchestraModelSeat("Challenger", "gpt-5.6-sol", "medium"),
            "Investigate an authorized KVM target with evidence and stop conditions.",
        )
        tokens, feedback = [], []
        runner = OrchestraRunner(
            "secret",
            emit_token=lambda role, model, delta: tokens.append((role, model, delta)),
            emit_feedback=feedback.append,
        )
        result = runner.run(config, "bounded local context")
        calls = _FakeOpenAI.instance.responses.calls
        self.assertEqual([call["model"] for call in calls],
                         ["gpt-6.3-astra", "gpt-5.6-sol", "gpt-6.3-astra"])
        self.assertTrue(all(call["reasoning"] == {"effort": "medium"} for call in calls))
        self.assertEqual(len(result["stages"]), 3)
        self.assertTrue(all(call["stream"] is True for call in calls))
        self.assertGreaterEqual(len(tokens), 6)
        self.assertEqual(len(feedback), 3)
        self.assertEqual([stage["robot_feedback"]["rating"] for stage in result["stages"]],
                         ["up", "down", "up"])
        self.assertEqual(result["feedback_controller"]["temperature_mode"], "prompt-level-proxy")
        self.assertFalse(result["submission_ready"])
        self.assertEqual(result["policy_decision"], "defer")

    def test_gradient_is_structural_not_truth_rating(self):
        ratings = orchestra_gradient_ratings([
            {"output": "EVIDENCE x UNKNOWN y NEXT CHECK z REJECT q"},
            {"output": "EVIDENCE x UNKNOWN y NEXT CHECK z"},
        ])
        self.assertEqual(ratings["evidence_labels"], 100)
        self.assertEqual(ratings["challenge_coverage"], 20)

    def test_robot_feedback_rates_handoff_labels_not_vulnerability_truth(self):
        good = orchestra_robot_feedback({"output": (
            "EVIDENCE config\nINFERENCE candidate\nUNKNOWN reachability\nNEXT CHECK reproduce")})
        weak = orchestra_robot_feedback({"output": "This is definitely exploitable."})
        self.assertEqual(good["rating"], "up")
        self.assertEqual(good["scope"], "handoff-structure-not-truth")
        self.assertEqual(weak["rating"], "down")
        self.assertEqual(weak["score"], 0)
        truncated = orchestra_robot_feedback({
            "output": "EVIDENCE x INFERENCE y UNKNOWN z NEXT CHECK q",
            "stream": {"complete": False, "final_event": "response.incomplete"},
        })
        self.assertEqual(truncated["rating"], "down")
        self.assertIn("incomplete", truncated["basis"])

    def test_pennylane_rgb_feedback_changes_next_prompt_profile(self):
        positive = orchestra_rgb_profile([{"rating": "up"}] * 4)
        negative = orchestra_rgb_profile([{"rating": "down"}] * 4)
        self.assertEqual(positive["backend"], "PennyLane default.qubit")
        self.assertEqual(len(positive["rgb"]), 3)
        self.assertNotEqual(positive["rgb"], negative["rgb"])
        self.assertNotEqual(positive["effective_temperature"],
                            negative["effective_temperature"])

    def test_kvm_static_pressure_receipt_separates_source_shape_from_runtime_proof(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            nested = root / "arch/x86/kvm/vmx/nested.c"
            vmx = root / "arch/x86/kvm/vmx/vmx.c"
            tests = root / "tools/testing/selftests/kvm/x86_64"
            nested.parent.mkdir(parents=True)
            tests.mkdir(parents=True)
            nested.write_text(
                "static bool __read_mostly nested_early_check = 0;\n"
                "VMX_MISC_MSR_LIST_MULTIPLIER\n"
                "count > nested_vmx_max_atomic_switch_msrs(vcpu)\n"
                "for (i = 0; i < vmcs12->vm_entry_msr_load_count; i++)\n"
                "for (j = 0; j < vmcs12->vm_exit_msr_load_count; j++)\n"
                "In the event of a \"late\" VM-Fail\n"
                "if (!enable_ept && !nested_early_check)\n"
                "if (unlikely(vmx->fail)) nested_vmx_restore_host_state(vcpu);\n")
            vmx.write_text("vmx->fail = __vmx_vcpu_run(vmx, regs, flags);\n")
            (tests / "unrelated.c").write_text("int main(void) { return 0; }\n")
            receipt = kvm_static_pressure_receipt(root)
            self.assertTrue(receipt["gates"]["quadratic_loop_shape_present"])
            self.assertTrue(receipt["gates"]["early_hardware_precheck_default_disabled"])
            self.assertTrue(receipt["gates"]["late_failure_unwind_expected_without_precheck"])
            self.assertFalse(receipt["gates"]["runtime_trigger_proven"])
            self.assertFalse(receipt["gates"]["existing_selftest_covers_recovery_pair"])
            self.assertFalse(receipt["submission_ready"])

    def test_kvm_proof_ladder_pairs_every_experiment_with_a_control(self):
        receipt = {
            "schema": "daybreak.kvm-static-pressure.v1",
            "source_hashes": {"nested.c": "a" * 64},
            "gates": {
                "count_cap_present": True, "quadratic_loop_shape_present": True,
                "late_hardware_fail_captured": True, "late_fail_dispatch_present": True,
                "recovery_call_present": True,
            },
        }
        ladder = kvm_proof_ladder(receipt, selftest_sha256="b" * 64,
                                  selftest_build_ok=True, kvm_available=False)
        self.assertEqual(ladder["next_rung"], "BLOCKED_NO_KVM")
        self.assertTrue(ladder["preflight"]["static_shape_verified"])
        self.assertEqual(len(ladder["rungs"]), 4)
        self.assertTrue(all(rung["control"] and rung["stop_if"] for rung in ladder["rungs"]))
        self.assertFalse(ladder["submission_ready"])

    @patch("http_transport.build_httpx_client", return_value=_FakeHttp())
    @patch("openai.OpenAI", _FakeOpenAI)
    def test_continuation_anchor_can_stop_before_turn_budget(self, _http):
        checkpoints = []
        runner = OrchestraRunner(
            "secret", decision_anchor=lambda checkpoint: checkpoints.append(checkpoint) or False)
        config = OrchestraConfig(
            OrchestraModelSeat("Scout", "gpt-6.3-astra"),
            OrchestraModelSeat("Challenger", "gpt-5.6-sol"),
            "Investigate an authorized KVM target and stop at the anchor checkpoint.", 7,
        )
        result = runner.run(config, "bounded local context")
        self.assertEqual(len(result["stages"]), 3)
        self.assertEqual(checkpoints[0]["turn_budget"], 7)


if __name__ == "__main__":
    unittest.main()
