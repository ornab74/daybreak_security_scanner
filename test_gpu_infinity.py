from __future__ import annotations

import base64
import gzip
import io
import json
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gpu_infinity import (
    GpuInfinityClient,
    atomic_private_json,
    build_cloud_init,
    load_connection,
    new_stream_token,
)


class _Response(io.BytesIO):
    status = 200
    def __enter__(self): return self
    def __exit__(self, *_): self.close()


class GpuInfinityTests(unittest.TestCase):
    def test_cloud_init_compresses_runner_and_never_embeds_prompt_plaintext(self):
        runner = b"print('runner')\n"
        prompt = "private bounded KVM evidence"
        token = new_stream_token()
        value = build_cloud_init(runner, prompt, token)
        self.assertIn("encoding: gzip+base64", value)
        self.assertNotIn(prompt, value)
        self.assertNotIn("print('runner')", value)
        encoded = value.split("content: ", 1)[1].splitlines()[0]
        self.assertEqual(gzip.decompress(base64.b64decode(encoded)), runner)

    def test_private_connection_record_and_permissions(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "connection.json"
            document = {"droplet_id": 1, "host": "127.0.0.1", "token": new_stream_token(), "deadline": 1.0}
            atomic_private_json(path, document)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(load_connection(path), document)
            path.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "permissions"):
                load_connection(path)

    @mock.patch("urllib.request.urlopen")
    def test_client_uses_bearer_and_bounded_event_cursor(self, urlopen):
        urlopen.return_value = _Response(json.dumps({"events": [], "done": False}).encode())
        client = GpuInfinityClient("127.0.0.1", "x" * 32)
        result = client.events(-5)
        request = urlopen.call_args.args[0]
        self.assertEqual(request.get_header("Authorization"), "Bearer " + "x" * 32)
        self.assertTrue(request.full_url.endswith("/events?after=0"))
        self.assertFalse(result["done"])


if __name__ == "__main__":
    unittest.main()
