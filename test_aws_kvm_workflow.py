import base64
import json
import unittest

from aws_kvm_workflow import (
    AWSKVMPlan,
    AWS_KVM_ARCHIVE_PREFLIGHT_USER_DATA,
    AWS_KVM_TARGET_BOOT_CONTROL_USER_DATA,
    AWS_KVM_EXPLORATORY_VMX_USER_DATA,
    AWS_KVM_EXPLORATORY_XSAVE_USER_DATA,
    AWS_KVM_CANDIDATE_VMX_EPT_NMI_USER_DATA,
    AWS_KVM_XFD_PREFLIGHT_USER_DATA,
    AWS_KVM_XSAVE_BOUNDARY_PREFLIGHT_USER_DATA,
    AWS_KVM_USER_DATA,
    KVMCTF_ARCHIVE_BYTES,
    KVMCTF_ARCHIVE_URL,
    MAX_USER_DATA_BYTES,
    _hourly_linux_price,
    _request_hash,
    exact_dry_run,
)
from kvmctf_lab import AWSError


def _plan() -> AWSKVMPlan:
    return AWSKVMPlan(
        region="us-east-1",
        instance_type="c7i.xlarge",
        image_id="ami-0123456789abcdef0",
        image_root_device="/dev/sda1",
        availability_zone="us-east-1a",
        subnet_id="subnet-0123456789abcdef0",
        security_group_id="sg-0123456789abcdef0",
        vpc_id="vpc-0123456789abcdef0",
        hourly_usd=0.1785,
        vcpus=4,
        client_token="daybreak-0123456789abcdef0123456789abcdef",
        name="daybreak-kvm-20261214t120000z",
    )


class _DryRunClient:
    def __init__(self, code="DryRunOperation"):
        self.code = code
        self.params = None

    def ec2_query(self, action, params):
        self.params = (action, dict(params))
        raise AWSError(412, f"{self.code}: rejected", code=self.code)


class AWSKVMWorkflowTests(unittest.TestCase):
    def test_user_data_is_bounded_secret_free_and_runs_real_kvm_control(self):
        encoded = AWS_KVM_USER_DATA.encode("utf-8")
        self.assertLess(len(encoded), MAX_USER_DATA_BYTES)
        self.assertIn("shutdown -h +12", AWS_KVM_USER_DATA)
        self.assertIn("trap finish EXIT", AWS_KVM_USER_DATA)
        self.assertIn("sleep 180", AWS_KVM_USER_DATA)
        self.assertIn("modprobe kvm_intel || true", AWS_KVM_USER_DATA)
        self.assertNotIn("modprobe kvm_intel nested=1", AWS_KVM_USER_DATA)
        self.assertIn("KVM_CREATE_VM", AWS_KVM_USER_DATA)
        self.assertIn("KVM_CREATE_VCPU", AWS_KVM_USER_DATA)
        self.assertIn("KVM_EXIT_HLT", AWS_KVM_USER_DATA)
        self.assertIn("DAYBREAK_KVM_CONTROL=PASS", AWS_KVM_USER_DATA)
        self.assertNotIn("AWS_ACCESS_KEY", AWS_KVM_USER_DATA)
        self.assertNotIn("AWS_SECRET", AWS_KVM_USER_DATA)
        self.assertNotIn("BEGIN PRIVATE KEY", AWS_KVM_USER_DATA)

    def test_archive_preflight_is_aws_only_bounded_and_integrity_checked(self):
        script = AWS_KVM_ARCHIVE_PREFLIGHT_USER_DATA
        self.assertLess(len(script.encode("utf-8")), MAX_USER_DATA_BYTES)
        self.assertIn(KVMCTF_ARCHIVE_URL, script)
        self.assertIn(str(KVMCTF_ARCHIVE_BYTES), script)
        self.assertIn("--max-filesize 3600000000", script)
        self.assertIn("timeout 720 curl", script)
        self.assertIn("--silent --show-error", script)
        self.assertIn("timeout 600 tar -tzf", script)
        self.assertIn("DAYBREAK_TARGET_ENTRY=", script)
        self.assertIn("DAYBREAK_TARGET_ENTRY_COUNT=", script)
        self.assertIn("sha256sum", script)
        self.assertIn("rm -f", script)
        self.assertIn("shutdown -h +12", script)
        self.assertIn("sleep 180", script)
        self.assertNotIn("AWS_ACCESS_KEY", script)
        self.assertNotIn("AWS_SECRET", script)

    def test_archive_workload_changes_only_user_data_and_receipt_metadata(self):
        control = _plan()
        archive = AWSKVMPlan(**{
            **control.__dict__, "workload": "archive-preflight",
        })
        control_params = control.query_params()
        archive_params = archive.query_params()
        self.assertEqual(
            base64.b64decode(archive_params["UserData"]).decode("utf-8"),
            AWS_KVM_ARCHIVE_PREFLIGHT_USER_DATA,
        )
        self.assertEqual(archive.safe_summary()["workload"], "archive-preflight")
        differing = {
            key for key in control_params
            if control_params[key] != archive_params[key]
        }
        self.assertEqual(differing, {"UserData"})

    def test_exact_target_boot_control_is_bounded_and_fail_closed(self):
        script = AWS_KVM_TARGET_BOOT_CONTROL_USER_DATA
        self.assertLess(len(script.encode("utf-8")), MAX_USER_DATA_BYTES)
        self.assertIn("kvmctf-6.18.54/bzImage/bzImage", script)
        self.assertIn("modules/6.18.54-kasan+", script)
        self.assertIn("kexec -l", script)
        self.assertIn("systemctl kexec", script)
        self.assertIn("DAYBREAK_TARGET_UNAME=", script)
        self.assertIn("DAYBREAK_TARGET_CREATE_VM=PASS", script)
        self.assertIn("shutdown -h +12", script)
        self.assertNotIn("AWS_ACCESS_KEY", script)

    def test_exploratory_vmx_is_bounded_and_labeled_non_target(self):
        script = AWS_KVM_EXPLORATORY_VMX_USER_DATA
        self.assertLess(len(script.encode("utf-8")), MAX_USER_DATA_BYTES)
        self.assertIn("DAYBREAK_STAGE=exploratory-vmx", script)
        self.assertIn("kvm-unit-tests", script)
        self.assertIn("ea91ac1763561b23e7eba3f7c1fa3d45f29b89be", script)
        self.assertIn("git -C /tmp/kvm-unit-tests fetch --depth 1", script)
        self.assertIn("EPT_A/D_disabled vmx_nmi_window_test vmx_guest_state_area_test", script)
        self.assertIn("DAYBREAK_EXPLORATORY_UNAME=", script)
        self.assertIn("DAYBREAK_EXPLORATORY_VMX=PASS", script)

    def test_exploratory_xsave_is_distinct_bounded_workload(self):
        script = AWS_KVM_EXPLORATORY_XSAVE_USER_DATA
        self.assertLess(len(script.encode("utf-8")), MAX_USER_DATA_BYTES)
        self.assertIn("DAYBREAK_STAGE=exploratory-xsave", script)
        self.assertIn("./x86/run ./x86/xsave.flat", script)
        self.assertIn("DAYBREAK_EXPLORATORY_XSAVE=PASS", script)
        self.assertNotIn("DAYBREAK_EXPLORATORY_VMX=PASS", script)

    def test_candidate_vmx_ept_nmi_combines_trigger_and_controls(self):
        script = AWS_KVM_CANDIDATE_VMX_EPT_NMI_USER_DATA
        self.assertLess(len(script.encode("utf-8")), MAX_USER_DATA_BYTES)
        self.assertIn("DAYBREAK_STAGE=candidate-vmx-ept-nmi", script)
        self.assertIn("poc-2de819924f1a43bd", script)
        self.assertIn("git -C /tmp/kvm-unit-tests apply --check", script)
        self.assertIn("daybreak_ept_failed_entry_nmi_trigger", script)
        self.assertIn("daybreak_ept_failed_entry_nmi_control_no_nmi", script)
        self.assertIn("daybreak_ept_failed_entry_nmi_control_valid_entry", script)
        self.assertIn("trigger EPT + failed entry + NMI", script)
        self.assertIn("control EPT + failed entry, no NMI", script)
        self.assertIn("control EPT + valid entry + NMI", script)
        self.assertIn("DAYBREAK_CANDIDATE_TRIGGER_AND_CONTROLS=PASS", script)
        self.assertIn("for round in 1 2", script)
        self.assertIn("DAYBREAK_CANDIDATE_TWO_ROUNDS=PASS", script)

    def test_candidate_rollback_nmi_runs_exact_matrix_twice_on_aws(self):
        from aws_kvm_workflow import AWS_KVM_CANDIDATE_VMX_ROLLBACK_NMI_USER_DATA
        script = AWS_KVM_CANDIDATE_VMX_ROLLBACK_NMI_USER_DATA
        self.assertLess(len(script.encode("utf-8")), MAX_USER_DATA_BYTES)
        self.assertIn("daybreak_failed_entry_nmi_trigger", script)
        self.assertIn("daybreak_failed_entry_nmi_control_no_event", script)
        self.assertIn("daybreak_failed_entry_nmi_control_valid_entry", script)
        self.assertIn("invalid interruptibility rejected at VM-entry", script)
        self.assertIn("for round in 1 2", script)
        self.assertIn("DAYBREAK_CANDIDATE_TWO_ROUNDS=PASS", script)

    def test_candidate_receipt_recovers_when_early_console_marker_is_truncated(self):
        import hashlib
        from validation_dispatcher import Dispatcher
        from aws_kvm_workflow import WORKLOAD_USER_DATA
        workload = "candidate-vmx-rollback-nmi"
        output = "\n".join((
            "Test suite: daybreak_failed_entry_nmi_trigger",
            "Test suite: daybreak_failed_entry_nmi_control_no_event",
            "Test suite: daybreak_failed_entry_nmi_control_valid_entry",
            "DAYBREAK_CANDIDATE_ROUND=1:RC=0",
            "DAYBREAK_CANDIDATE_ROUND=2:RC=0",
            "DAYBREAK_CANDIDATE_TWO_ROUNDS=PASS",
            "DAYBREAK_CANDIDATE_ROLLBACK_NMI=PASS",
            "DAYBREAK_RESULT=PASS", "DAYBREAK_COMPLETE=1",
        ))
        receipt = {
            "workload": workload,
            "selected_plan": {"user_data_sha256": hashlib.sha256(
                WORKLOAD_USER_DATA[workload].encode()).hexdigest()},
            "result": {"console_output": output, "markers": {
                "candidate_two_rounds": True, "script_pass": True, "complete": True,
                "candidate_source_installed": False,
            }, "cleanup": {"final_state": "terminated"}, "leftovers": {"clean": True}},
            "network_cleanup": {"verified_deleted": True},
        }
        self.assertTrue(Dispatcher._candidate_receipt_complete(receipt, workload))
        receipt["selected_plan"]["user_data_sha256"] = "0" * 64
        self.assertFalse(Dispatcher._candidate_receipt_complete(receipt, workload))

    def test_candidate_preflights_are_aws_only_bounded_xsave_builds(self):
        for script, stage, marker in (
            (AWS_KVM_XFD_PREFLIGHT_USER_DATA, "candidate-xfd-preflight", "DAYBREAK_XFD_PREFLIGHT=PASS"),
            (AWS_KVM_XSAVE_BOUNDARY_PREFLIGHT_USER_DATA, "candidate-xsave-boundary-preflight", "DAYBREAK_XSAVE_BOUNDARY_PREFLIGHT=PASS"),
        ):
            self.assertLess(len(script.encode("utf-8")), MAX_USER_DATA_BYTES)
            self.assertIn(f"DAYBREAK_STAGE={stage}", script)
            self.assertIn("kvm-unit-tests", script)
            self.assertIn("./x86/run ./x86/xsave.flat", script)
            self.assertIn(marker, script)
        self.assertIn("DAYBREAK_XFD_FEATURE=", AWS_KVM_XFD_PREFLIGHT_USER_DATA)

    def test_plan_is_exactly_one_zero_ingress_console_only_node(self):
        plan = _plan()
        actual = plan.query_params()
        dry_run = plan.query_params(dry_run=True)
        self.assertEqual(dry_run.pop("DryRun"), "true")
        self.assertEqual(dry_run, actual)
        self.assertEqual(actual["MinCount"], "1")
        self.assertEqual(actual["MaxCount"], "1")
        self.assertEqual(actual["InstanceInitiatedShutdownBehavior"], "terminate")
        self.assertEqual(actual["MetadataOptions.HttpTokens"], "required")
        self.assertEqual(actual["CpuOptions.NestedVirtualization"], "enabled")
        self.assertEqual(actual["BlockDeviceMapping.1.Ebs.Encrypted"], "true")
        self.assertEqual(actual["NetworkInterface.1.AssociatePublicIpAddress"], "true")
        self.assertNotIn("KeyName", actual)
        self.assertFalse(any(key.startswith("IamInstanceProfile") for key in actual))
        self.assertEqual(
            base64.b64decode(actual["UserData"]).decode("utf-8"),
            AWS_KVM_USER_DATA,
        )
        self.assertEqual(_request_hash(actual), _request_hash(plan.query_params(dry_run=True)))

    def test_dry_run_accepts_only_aws_dry_run_operation(self):
        allowed = _DryRunClient()
        result = exact_dry_run(allowed, _plan())
        self.assertTrue(result["passed"])
        self.assertEqual(allowed.params[0], "RunInstances")
        self.assertEqual(allowed.params[1]["DryRun"], "true")

        denied = _DryRunClient("UnauthorizedOperation")
        result = exact_dry_run(denied, _plan())
        self.assertFalse(result["passed"])
        self.assertEqual(result["aws_code"], "UnauthorizedOperation")

    def test_price_parser_selects_hourly_linux_on_demand_dimension(self):
        product = {
            "product": {"attributes": {"instanceType": "c7i.xlarge"}},
            "terms": {"OnDemand": {"sku.term": {"priceDimensions": {
                "sku.term.dim": {
                    "unit": "Hrs", "beginRange": "0",
                    "pricePerUnit": {"USD": "0.1785000000"},
                },
                "ignored": {
                    "unit": "Quantity", "beginRange": "0",
                    "pricePerUnit": {"USD": "1.00"},
                },
            }}}},
        }
        value = _hourly_linux_price({"PriceList": [json.dumps(product)]}, "c7i.xlarge")
        self.assertEqual(value, 0.1785)


if __name__ == "__main__":
    unittest.main()
