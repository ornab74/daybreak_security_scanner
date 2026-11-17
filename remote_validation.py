from __future__ import annotations

"""Strict SSH transport for a dedicated Daybreak gVisor validation node."""

from dataclasses import dataclass
import json
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any

from poc_lab import PoCJob, ValidationReceipt, build_bundle

_HOST_RE = re.compile(r"^(?:[A-Za-z0-9._-]+@)?[A-Za-z0-9.-]+$")


@dataclass(frozen=True, slots=True)
class RemoteNode:
    host: str
    identity_file: Path
    known_hosts_file: Path
    port: int = 22

    def validate(self) -> "RemoteNode":
        if not _HOST_RE.fullmatch(self.host) or self.host.startswith("-"):
            raise ValueError("remote host must be a simple user@host or hostname")
        identity = self.identity_file.expanduser().resolve(strict=True)
        known_hosts = self.known_hosts_file.expanduser().resolve(strict=True)
        if not identity.is_file() or not known_hosts.is_file():
            raise ValueError("identity and known_hosts must be regular files")
        if not 1 <= int(self.port) <= 65535:
            raise ValueError("SSH port must be 1..65535")
        return self

    def ssh_command(self) -> list[str]:
        self.validate()
        return [
            "ssh",
            "-p", str(self.port),
            "-i", str(self.identity_file.expanduser().resolve()),
            "-o", "BatchMode=yes",
            "-o", "IdentitiesOnly=yes",
            "-o", "PasswordAuthentication=no",
            "-o", "KbdInteractiveAuthentication=no",
            "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={self.known_hosts_file.expanduser().resolve()}",
            "-o", "ClearAllForwardings=yes",
            "-o", "ForwardAgent=no",
            "-o", "PermitLocalCommand=no",
            "-o", "RequestTTY=no",
            self.host,
            "daybreak-node", "validate-stdin",
        ]


class RemoteGVisorValidator:
    def __init__(self, node: RemoteNode) -> None:
        self.node = node.validate()

    def run(self, job: PoCJob, source_dir: Path) -> dict[str, Any]:
        job.validate()
        with tempfile.TemporaryDirectory(prefix="daybreak-remote-") as temp:
            bundle = build_bundle(job, source_dir, Path(temp) / "job.tar.gz")
            command = self.node.ssh_command()
            with bundle.open("rb") as handle:
                result = subprocess.run(
                    command,
                    stdin=handle,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=job.policy.timeout_seconds + 45,
                    check=False,
                )
            if result.returncode != 0:
                detail = result.stderr[:4096].decode("utf-8", errors="replace")
                raise RuntimeError(f"remote validation node rejected the job: {detail}")
            if len(result.stdout) > 2 * 1024 * 1024:
                raise RuntimeError("remote validation receipt exceeded size limit")
            payload = json.loads(result.stdout.decode("utf-8"))
            required = {"job_id", "finding_fingerprint", "source_digest", "runtime", "node_id", "outcome", "policy"}
            if not required.issubset(payload):
                raise RuntimeError("remote node returned an incomplete receipt")
            if payload["job_id"] != job.job_id or payload["source_digest"] != job.source_digest:
                raise RuntimeError("remote receipt is not bound to the submitted job")
            return payload
