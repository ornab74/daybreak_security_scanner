import io
import json
import stat
import tempfile
import unittest
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import httpx
from kvmctf_lab import (
    CLOUD_INIT,
    KVM_VECTOR_CANDIDATES,
    KvmResearchPlan,
    AWSClient,
    BugcrowdClient,
    DigitalOceanClient,
    DigitalOceanError,
    DropletPlan,
    HackerOneClient,
    build_kvm_mission_receipt,
    build_kvm_preflight,
    build_kvm_evidence_manifest,
    format_plan,
    format_vector_candidate,
    kvmctf_atlas_records,
    vector_atlas_records,
    write_kvm_mission_receipt,
    write_kvm_evidence_manifest,
    verify_kvm_evidence_manifest,
    write_kvm_evidence_verification,
    write_kvm_research_plan,
)


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class KvmctfLabTests(unittest.TestCase):
    def test_read_only_program_clients_normalize_open_work(self):
        seen = []

        def respond(request):
            seen.append(request)
            if request.url.host == "api.hackerone.com":
                return httpx.Response(200, json={"data": [
                    {"id": "1", "attributes": {"title": "Open report", "state": "needs-more-info",
                                                "created_at": "2026-01-01T00:00:00Z",
                                                "first_program_activity_at": "2026-01-02T00:00:00Z"}},
                    {"id": "2", "attributes": {"title": "Done", "state": "resolved",
                                                "created_at": "2026-01-01T00:00:00Z",
                                                "closed_at": "2026-01-03T00:00:00Z"}},
                ]})
            return httpx.Response(200, json={"data": [
                {"id": "B1", "title": "Open submission", "state": "new", "severity": "p3_moderate"},
            ], "pagination": {"has_more": False}})

        client = httpx.Client(transport=httpx.MockTransport(respond))
        hackerone = HackerOneClient("researcher", "h1-token", http_client=client)
        bugcrowd = BugcrowdClient("Token bc-token", http_client=client)
        all_h1 = hackerone.reports()
        self.assertEqual([row["id"] for row in all_h1], ["1", "2"])
        self.assertEqual((all_h1[0]["waiting_on"], all_h1[0]["response_state"]), ("me", "received"))
        self.assertEqual(all_h1[1]["lifecycle"], "closed")
        self.assertEqual([row["id"] for row in hackerone.open_reports()], ["1"])
        self.assertEqual([row["id"] for row in bugcrowd.open_submissions()], ["B1"])
        self.assertTrue(all(request.method == "GET" for request in seen))
        self.assertNotIn("h1-token", " ".join(str(request.url) for request in seen))
        bc_request = next(request for request in seen if request.url.host == "hacker-api.bugcrowd.com")
        self.assertEqual(bc_request.url.path, "/v1/submissions")
        self.assertEqual(bc_request.headers["authorization"], "Token bc-token")
        client.close()

    def test_aws_identity_uses_sigv4_without_leaking_secret(self):
        observed = {}

        def respond(request):
            observed["request"] = request
            return httpx.Response(200, content=b"""<GetCallerIdentityResponse>
              <GetCallerIdentityResult><Account>123456789012</Account>
              <Arn>arn:aws:iam::123456789012:user/daybreak</Arn><UserId>AIDATEST</UserId>
              </GetCallerIdentityResult></GetCallerIdentityResponse>""")

        http_client = httpx.Client(transport=httpx.MockTransport(respond))
        client = AWSClient({
            "access_key_id": "ASIAABCDEFGHIJKLMNOP",
            "secret_access_key": "s" * 40,
            "session_token": "temporary-token",
            "region": "us-east-1",
        }, http_client=http_client)
        identity = client.identity(now=datetime(2026, 12, 13, tzinfo=timezone.utc))
        authorization = observed["request"].headers["authorization"]
        self.assertIn("AWS4-HMAC-SHA256 Credential=ASIAABCDEFGHIJKLMNOP/", authorization)
        self.assertNotIn("s" * 40, authorization)
        self.assertEqual(identity["account"], "123456789012")
        http_client.close()

    def test_aws_json_api_uses_fixed_httpx_sigv4_endpoint(self):
        observed = {}

        def respond(request):
            observed["request"] = request
            return httpx.Response(200, json={"Quota": {"Value": 192.0}})

        http_client = httpx.Client(transport=httpx.MockTransport(respond))
        client = AWSClient({
            "access_key_id": "ASIAABCDEFGHIJKLMNOP",
            "secret_access_key": "s" * 40,
            "session_token": "temporary-token",
            "region": "us-east-1",
        }, http_client=http_client)
        document = client.json_api(
            "servicequotas",
            "GetServiceQuota",
            {"ServiceCode": "ec2", "QuotaCode": "L-1216C47A"},
            now=datetime(2026, 12, 14, tzinfo=timezone.utc),
        )
        request = observed["request"]
        self.assertEqual(request.url.host, "servicequotas.us-east-1.amazonaws.com")
        self.assertEqual(request.headers["x-amz-target"], "ServiceQuotasV20190624.GetServiceQuota")
        self.assertIn("/us-east-1/servicequotas/aws4_request", request.headers["authorization"])
        self.assertNotIn("s" * 40, request.headers["authorization"])
        self.assertEqual(document["Quota"]["Value"], 192.0)
        http_client.close()

    def test_cloud_init_does_not_wait_on_itself(self):
        self.assertNotIn("After=network-online.target cloud-final.service", CLOUD_INIT)
        self.assertIn("After=network-online.target", CLOUD_INIT)
        self.assertIn("qemu-system-x86", CLOUD_INIT)
        self.assertIn("KVM_API_VERSION=", CLOUD_INIT)
        self.assertIn("fcntl.ioctl(device, 0xAE00, 0)", CLOUD_INIT)

    def test_droplet_plan_is_bounded_and_omits_cloud_init_from_preview(self):
        plan = DropletPlan("daybreak-kvmctf-lab", "nyc3", "s-4vcpu-8gb", ssh_key_ids=(61567073,))
        body = plan.request_body()
        self.assertEqual(body["tags"], ["daybreak", "kvmctf-research"])
        self.assertEqual(body["ssh_keys"], [61567073])
        self.assertFalse(body["backups"])
        self.assertIn("build-essential", body["user_data"])
        self.assertNotIn("user_data", format_plan(plan))

    def test_droplet_plan_rejects_unsafe_identifiers(self):
        with self.assertRaises(ValueError):
            DropletPlan("../../bad", "nyc3", "s-2vcpu-4gb").validate()
        with self.assertRaises(ValueError):
            DropletPlan("valid-name", "https://example.test", "s-2vcpu-4gb").validate()

    def test_atlas_records_are_hypotheses_with_stable_subsystem_paths(self):
        records = kvmctf_atlas_records()
        self.assertEqual(len(records), 50)
        self.assertTrue(all(row["status"] == "Open" for row in records))
        self.assertTrue(all(row["severity"] == "Unknown" for row in records))
        self.assertIn("arch/x86/kvm/mmu", {row["path"] for row in records})
        self.assertEqual(sum(row["path"] == "arch/x86/kvm/mmu" for row in records), 5)
        self.assertEqual(len({row["sourceId"] for row in records}), len(records))

    def test_vector_candidate_preserves_evidence_and_uncertainty(self):
        candidate = KVM_VECTOR_CANDIDATES[0]
        rendered = format_vector_candidate(candidate)
        self.assertEqual(candidate.candidate_id, "KVM-VECTOR-001")
        self.assertIn("NOT VALIDATED", candidate.state)
        self.assertIn("Source:", rendered)
        self.assertIn("Control:", rendered)
        self.assertIn("Sink:", rendered)
        self.assertIn("COUNTEREVIDENCE", rendered)
        self.assertIn("STOP / DISMISS CONDITIONS", rendered)
        self.assertGreaterEqual(len(candidate.validation_steps), 4)

    def test_vector_atlas_is_granular_and_never_claims_severity(self):
        records = vector_atlas_records()
        self.assertEqual(len(records), 6)
        self.assertTrue(all(row["status"] == "Open" for row in records))
        self.assertTrue(all(row["severity"] == "Unknown" for row in records))
        self.assertTrue(all("unvalidated" in row["detail"].lower() for row in records))
        self.assertEqual(len({row["sourceId"] for row in records}), len(records))

    def test_mission_receipt_is_secret_free_and_defers_unvalidated_candidate(self):
        droplet = {
            "id": 123,
            "name": "daybreak-kvmctf-kvm",
            "status": "active",
            "region": {"slug": "nyc3"},
            "size_slug": "s-2vcpu-4gb",
            "networks": {"v4": [{"ip_address": "203.0.113.10"}]},
        }
        receipt = build_kvm_mission_receipt(
            services={"openai": True, "digitalocean": True}, droplet=droplet
        )
        encoded = json.dumps(receipt)
        self.assertEqual(receipt["candidate"]["policy_decision"], "defer")
        self.assertFalse(receipt["gates"]["submission_ready"])
        self.assertNotIn("203.0.113.10", encoded)
        self.assertNotIn("token", encoded.lower())
        with tempfile.TemporaryDirectory() as folder:
            path = write_kvm_mission_receipt(
                Path(folder) / "mission.json",
                services={"openai": True, "digitalocean": True},
                droplet=droplet,
            )
            self.assertEqual(json.loads(path.read_text())["schema"], receipt["schema"])
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_preflight_separates_operational_readiness_from_exploit_proof(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            kernel = root / "linux"
            nested = kernel / "arch/x86/kvm/vmx/nested.c"
            vmx = kernel / "arch/x86/include/asm/vmx.h"
            nested.parent.mkdir(parents=True)
            vmx.parent.mkdir(parents=True)
            nested.write_text("anchor\n" * 5310, encoding="utf-8")
            vmx.write_text("anchor\n" * 168, encoding="utf-8")
            plan = KvmResearchPlan(
                target_summary="Bounded candidate research",
                scope_constraints=["authorized", "no third parties", "preserve evidence"],
                phases=[
                    {"name": f"phase-{i}", "objective": "test whether", "evidence": [], "stop_conditions": []}
                    for i in range(3)
                ],
                experiment_queue=["test a", "test b", "test c"],
                evidence_checklist=["hashes", "config", "output"],
                disclosure_checklist=["freeze", "report", "publish"],
            )
            plan_path = write_kvm_research_plan(plan, root / "plan.json")
            receipt_path = write_kvm_mission_receipt(
                root / "receipt.json",
                services={"openai": True, "digitalocean": True},
                droplet={"status": "active", "name": "daybreak-node"},
                plan=plan,
            )
            result = build_kvm_preflight(
                services={"openai": True, "digitalocean": True},
                local_scan={"files_scanned": 30, "findings": 0},
                droplet={"status": "active", "name": "daybreak-node"},
                plan_path=plan_path,
                receipt_path=receipt_path,
                kernel_root=kernel,
            )
            self.assertTrue(result["workflow_ready"])
            self.assertFalse(result["submission_ready"])
            self.assertEqual(result["policy_decision"], "defer")
            self.assertTrue(all(item["status"] == "pass" for item in result["source_anchors"]))
            self.assertNotIn("token", json.dumps(result).lower())

    def test_preflight_fails_closed_when_artifacts_are_missing(self):
        with tempfile.TemporaryDirectory() as folder:
            result = build_kvm_preflight(
                services={"openai": False, "digitalocean": False},
                kernel_root=Path(folder) / "missing",
                plan_path=Path(folder) / "missing-plan.json",
                receipt_path=Path(folder) / "missing-receipt.json",
            )
            self.assertFalse(result["workflow_ready"])
            self.assertFalse(result["submission_ready"])
            statuses = {item["id"]: item["status"] for item in result["checks"]}
            self.assertEqual(statuses["research-plan"], "fail")
            self.assertEqual(statuses["source-anchors"], "fail")

    def test_evidence_manifest_hashes_only_bounded_ready_artifacts(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "openai-research-plan.json").write_text('{"plan":true}\n', encoding="utf-8")
            (root / "mission-readiness.json").write_text('{"defer":true}\n', encoding="utf-8")
            (root / "mission-preflight.json").write_text(json.dumps({
                "schema": "daybreak.kvmctf.preflight.v1",
                "workflow_ready": True,
                "submission_ready": False,
                "policy_decision": "defer",
            }), encoding="utf-8")
            document = build_kvm_evidence_manifest(research_root=root)
            self.assertTrue(document["evidence_frozen"])
            self.assertFalse(document["submission_ready"])
            self.assertEqual(len(document["artifacts"]), 3)
            self.assertEqual(len(document["artifact_set_sha256"]), 64)
            self.assertNotIn(str(root), json.dumps(document))
            path = write_kvm_evidence_manifest(root / "evidence-manifest.json", research_root=root)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_evidence_manifest_rejects_links_and_outside_paths(self):
        with tempfile.TemporaryDirectory() as folder, tempfile.TemporaryDirectory() as outside:
            root = Path(folder)
            target = Path(outside) / "secret.txt"
            target.write_text("secret", encoding="utf-8")
            link = root / "linked.json"
            link.symlink_to(target)
            with self.assertRaisesRegex(ValueError, "missing or outside"):
                build_kvm_evidence_manifest(research_root=root, artifact_paths=(target,))
            with self.assertRaisesRegex(ValueError, "symbolic link"):
                build_kvm_evidence_manifest(research_root=root, artifact_paths=(link,))

    def test_evidence_verification_detects_drift_and_writes_private_receipt(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "openai-research-plan.json").write_text('{"plan":true}\n', encoding="utf-8")
            (root / "mission-readiness.json").write_text('{"defer":true}\n', encoding="utf-8")
            (root / "mission-preflight.json").write_text(json.dumps({
                "schema": "daybreak.kvmctf.preflight.v1",
                "workflow_ready": True,
                "submission_ready": False,
                "policy_decision": "defer",
            }), encoding="utf-8")
            manifest = write_kvm_evidence_manifest(root / "evidence-manifest.json", research_root=root)
            result = verify_kvm_evidence_manifest(manifest, research_root=root)
            self.assertTrue(result["integrity_valid"])
            self.assertFalse(result["submission_ready"])
            receipt = write_kvm_evidence_verification(
                root / "evidence-verification.json", manifest_path=manifest, research_root=root
            )
            self.assertEqual(stat.S_IMODE(receipt.stat().st_mode), 0o600)
            (root / "mission-readiness.json").write_text('{"defer":false}\n', encoding="utf-8")
            drifted = verify_kvm_evidence_manifest(manifest, research_root=root)
            self.assertFalse(drifted["integrity_valid"])
            self.assertEqual(
                next(item for item in drifted["checks"] if item["path"] == "mission-readiness.json")["status"],
                "fail",
            )

    @mock.patch("urllib.request.urlopen")
    def test_account_request_uses_bearer_header_without_leaking_token(self, urlopen):
        urlopen.return_value = _Response(json.dumps({"account": {"status": "active"}}).encode())
        account = DigitalOceanClient("secret-token").account()
        request = urlopen.call_args.args[0]
        self.assertEqual(request.get_header("Authorization"), "Bearer secret-token")
        self.assertEqual(account["status"], "active")

    @mock.patch("urllib.request.urlopen")
    def test_api_error_uses_safe_remote_message(self, urlopen):
        urlopen.side_effect = urllib.error.HTTPError(
            "https://api.digitalocean.com/v2/account", 401, "Unauthorized", {},
            io.BytesIO(b'{"id":"Unauthorized","message":"Unable to authenticate you"}'),
        )
        with self.assertRaisesRegex(DigitalOceanError, "Unable to authenticate you"):
            DigitalOceanClient("secret-token").account()


if __name__ == "__main__":
    unittest.main()
