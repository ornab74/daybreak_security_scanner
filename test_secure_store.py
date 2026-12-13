from __future__ import annotations

import tempfile
import unittest
import stat
from pathlib import Path
from unittest.mock import patch

import secure_store


class SecureStoreTests(unittest.TestCase):
    def test_owner_only_file_vault_when_os_keyring_is_unavailable(self):
        with tempfile.TemporaryDirectory() as folder:
            master_path = Path(folder) / "vault" / "master_key.bin"
            with (
                patch.object(secure_store, "_MASTER_KEY_FILE", master_path),
                patch.object(secure_store.keyring, "get_password", side_effect=RuntimeError("no keyring")),
            ):
                first = secure_store._get_or_create_master_key()
                second = secure_store._get_or_create_master_key()

            self.assertEqual(first, second)
            self.assertEqual(len(first), 32)
            self.assertEqual(master_path.read_bytes(), first)
            self.assertEqual(stat.S_IMODE(master_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(master_path.parent.stat().st_mode), 0o700)

    def test_service_credentials_are_independent_authenticated_ciphertexts(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            openai_path = root / "openai.json"
            do_path = root / "digitalocean.json"
            aws_path = root / "aws.json"
            vault_path = root / "daybreak-vault.sqlite3"
            key = b"K" * 32
            with (
                patch.object(secure_store, "_SECRET_FILE", openai_path),
                patch.object(secure_store, "_DO_SECRET_FILE", do_path),
                patch.object(secure_store, "_AWS_SECRET_FILE", aws_path),
                patch.object(secure_store, "_VAULT_DB", vault_path),
                patch.object(secure_store, "_get_or_create_master_key", return_value=key),
            ):
                secure_store.save_api_key("openai-test-secret")
                secure_store.save_digitalocean_pat("do-test-secret")
                secure_store.save_aws_credentials(
                    "ASIAABCDEFGHIJKLMNOP", "s" * 40, "temporary-session-token", "us-east-1"
                )
                secure_store.save_hackerone_credentials("researcher", "h1-secret-token")
                secure_store.save_bugcrowd_credentials("bc-secret-token")

                self.assertEqual(secure_store.load_api_key(), "openai-test-secret")
                self.assertEqual(secure_store.load_digitalocean_pat(), "do-test-secret")
                vault_bytes = vault_path.read_bytes()
                self.assertNotIn(b"openai-test-secret", vault_bytes)
                self.assertNotIn(b"do-test-secret", vault_bytes)
                self.assertNotIn(b"temporary-session-token", vault_bytes)
                self.assertNotIn(b"h1-secret-token", vault_bytes)
                self.assertNotIn(b"bc-secret-token", vault_bytes)
                self.assertEqual(secure_store.load_aws_credentials()["region"], "us-east-1")
                self.assertEqual(secure_store.load_hackerone_credentials()["identifier"], "researcher")
                self.assertEqual(secure_store.load_bugcrowd_credentials()["token"], "bc-secret-token")

                secure_store.forget_api_key()
                self.assertFalse(secure_store.has_saved_key())
                self.assertEqual(secure_store.load_digitalocean_pat(), "do-test-secret")

                secure_store.forget_digitalocean_pat()
                self.assertFalse(secure_store.has_saved_digitalocean_pat())
                secure_store.forget_aws_credentials()
                self.assertFalse(secure_store.has_saved_aws_credentials())
                secure_store.forget_hackerone_credentials()
                secure_store.forget_bugcrowd_credentials()

    def test_json_import_is_encrypted_and_source_is_preserved(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "session.json"
            source.write_text('{"token":"do-not-store-plaintext"}', encoding="utf-8")
            vault_path = root / "vault.sqlite3"
            key = b"V" * 32
            with patch.object(secure_store, "_get_or_create_master_key", return_value=key):
                vault = secure_store.SecureVault(vault_path)
                result = vault.import_json(source, record_key="artifact/session")
                self.assertEqual(result["source_preserved"], True)
                self.assertEqual(vault.get("artifact/session"), source.read_bytes())
            self.assertTrue(source.exists())
            self.assertNotIn(b"do-not-store-plaintext", vault_path.read_bytes())
            self.assertEqual(stat.S_IMODE(vault_path.stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
