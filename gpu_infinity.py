"""Bounded client and cloud-init builder for the temporary GPU Infinity Loop."""
from __future__ import annotations

import base64
import gzip
import json
import secrets
import urllib.request
from typing import Any

from secure_store import SecureVault

DEFAULT_CONNECTION_REF = "gpu-infinity/connection"
DEFAULT_RECEIPT_REF = "gpu-infinity/receipt"
_ALLOWED_REFS = frozenset({DEFAULT_CONNECTION_REF, DEFAULT_RECEIPT_REF})


def atomic_private_json(record_ref: str, document: dict[str, Any]) -> str:
    """Persist a bounded JSON record in AES-GCM SQLite without a sidecar file."""
    if record_ref not in _ALLOWED_REFS or not isinstance(document, dict):
        raise ValueError("Unsupported private GPU record.")
    payload = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(payload) > 2 * 1024 * 1024:
        raise ValueError("Private GPU record exceeds 2 MiB.")
    vault = SecureVault()
    vault.put(record_ref, payload, media_type="application/json")
    if vault.get(record_ref) != payload:
        raise ValueError("Private GPU record could not be verified.")
    return "vault:" + record_ref


def new_stream_token() -> str:
    return secrets.token_urlsafe(32)


def build_cloud_init(runner: bytes, prompt: str, token: str) -> str:
    if not 32 <= len(token) <= 128 or not all(ch.isalnum() or ch in "-_" for ch in token):
        raise ValueError("Invalid GPU stream token")
    if len(runner) > 512_000 or len(prompt.encode()) > 120_000:
        raise ValueError("GPU runner or prompt exceeds cloud-init limit")
    runner_b64 = base64.b64encode(gzip.compress(runner, compresslevel=9)).decode()
    prompt_b64 = base64.b64encode(gzip.compress(prompt.encode(), compresslevel=9)).decode()
    return f"""#cloud-config
package_update: true
packages: [git, jq, python3-venv, curl]
write_files:
  - path: /usr/local/lib/daybreak-gpu-runner.py
    permissions: '0700'
    encoding: gzip+base64
    content: {runner_b64}
  - path: /etc/daybreak-gpu-prompt.txt
    permissions: '0600'
    encoding: gzip+base64
    content: {prompt_b64}
  - path: /etc/systemd/system/daybreak-gpu.service
    permissions: '0600'
    content: |
      [Unit]
      Description=Temporary Daybreak GPU Infinity Loop
      After=network-online.target
      Wants=network-online.target
      [Service]
      Type=simple
      Environment=DAYBREAK_STREAM_TOKEN={token}
      ExecStart=/usr/bin/python3 /usr/local/lib/daybreak-gpu-runner.py
      Restart=no
      [Install]
      WantedBy=multi-user.target
runcmd:
  - [systemctl, daemon-reload]
  - [systemctl, enable, --now, daybreak-gpu.service]
"""


class GpuInfinityClient:
    def __init__(self, host: str, token: str, *, timeout: float = 15):
        if not host or any(ch not in "0123456789abcdefABCDEF:." for ch in host):
            raise ValueError("Invalid GPU stream host")
        self.base = f"http://{host}"
        self.token = token
        self.timeout = timeout

    def get(self, path: str) -> dict[str, Any]:
        if not path.startswith("/") or ".." in path:
            raise ValueError("Invalid GPU stream path")
        request = urllib.request.Request(self.base + path, headers={"Authorization": "Bearer " + self.token})
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            raw = response.read(2 * 1024 * 1024 + 1)
        if len(raw) > 2 * 1024 * 1024:
            raise ValueError("GPU stream response exceeds 2 MiB")
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise ValueError("GPU stream returned a non-object")
        return value

    def events(self, after: int = 0) -> dict[str, Any]:
        return self.get(f"/events?after={max(0, int(after))}")

    def receipt(self) -> dict[str, Any]:
        return self.get("/receipt")


def load_connection(record_ref: str = DEFAULT_CONNECTION_REF) -> dict[str, Any]:
    if record_ref != DEFAULT_CONNECTION_REF:
        raise ValueError("GPU stream connection is unavailable")
    raw = SecureVault().get(record_ref)
    if raw is None or len(raw) > 16_384:
        raise ValueError("GPU stream connection is unavailable")
    value = json.loads(raw)
    if not isinstance(value, dict) or set(value) != {"droplet_id", "host", "token", "deadline"}:
        raise ValueError("GPU stream connection record is invalid")
    return value
