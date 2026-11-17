from pathlib import Path

import pytest

from poc_lab import (
    SandboxPolicy,
    PoCJob,
    build_bundle,
    canonical_source_digest,
    create_job,
    docker_command,
    safe_extract_bundle,
)
from security_invariants import SecurityInvariantCompiler


IMAGE = "registry.example/daybreak-python@sha256:" + "b" * 64


def finding():
    return {
        "fingerprint": "abc123def456abc123de",
        "rule_id": "DBS201",
        "engine": "command",
        "severity": "high",
        "confidence": 0.88,
        "path": "runner.py",
        "line": 3,
        "title": "Shell command execution enabled",
        "evidence": "subprocess.run(..., shell=True)",
        "guidance": "Use argv arrays",
    }


def source(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "runner.py").write_text("print('ok')\n", encoding="utf-8")
    (root / ".env").write_text("TOKEN=secret\n", encoding="utf-8")
    return root


def test_job_rejects_mutable_image_and_network(tmp_path):
    root = source(tmp_path)
    digest = canonical_source_digest(root)
    with pytest.raises(ValueError):
        PoCJob("daybreak-abcdefgh", finding(), digest, "python:3.13", ("python", "runner.py")).validate()
    with pytest.raises(ValueError):
        create_job(
            finding(),
            root,
            image=IMAGE,
            argv=["python", "runner.py"],
            policy=SandboxPolicy(network="bridge"),
        )


def test_generated_container_command_is_runsc_networkless_and_nonprivileged(tmp_path):
    root = source(tmp_path)
    job = create_job(finding(), root, image=IMAGE, argv=["python", "runner.py"])
    command = docker_command(job, root)
    joined = " ".join(command)
    assert "--pull=never" in joined\n    assert "--runtime=runsc" in joined
    assert "--network=none" in joined
    assert "--cap-drop=ALL" in joined
    assert "--security-opt=no-new-privileges" in joined
    assert "--read-only" in joined
    assert "readonly" in joined
    assert command[-3:] == [IMAGE, "python", "runner.py"]


def test_bundle_excludes_env_and_round_trips_source_digest(tmp_path):
    root = source(tmp_path)
    job = create_job(finding(), root, image=IMAGE, argv=["python", "runner.py"])
    archive = build_bundle(job, root, tmp_path / "job.tar.gz")
    restored_job, restored_source = safe_extract_bundle(archive, tmp_path / "extract")
    assert restored_job.job_id == job.job_id
    assert (restored_source / "runner.py").is_file()
    assert not (restored_source / ".env").exists()
    assert canonical_source_digest(restored_source) == job.source_digest


def test_invariant_proof_rejects_runtime_substitution(tmp_path):
    root = source(tmp_path)
    job = create_job(finding(), root, image=IMAGE, argv=["python", "runner.py"])
    contract = SecurityInvariantCompiler.compile(job.to_dict())
    receipt = {
        "image": IMAGE,
        "runtime": "runsc",
        "source_digest": job.source_digest,
        "finding_fingerprint": job.finding_fingerprint,
        "exit_code": 0,
        "expected_exit_codes": [0],
        "policy": job.to_dict()["policy"],
    }
    assert SecurityInvariantCompiler.evaluate(contract, receipt).gate is True
    receipt["runtime"] = "runc"
    assert SecurityInvariantCompiler.evaluate(contract, receipt).gate is False
