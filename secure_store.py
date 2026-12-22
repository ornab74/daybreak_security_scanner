from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
from contextlib import closing
from pathlib import Path

import keyring
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from platformdirs import user_data_dir

APP_NAME = "DaybreakSecurityScanner"
APP_AUTHOR = "Local"
KEYRING_SERVICE = "DaybreakSecurityScanner.AESGCM.v1"
KEYRING_ACCOUNT = "master-key"
AAD = b"DaybreakSecurityScanner|openai-api-key|v1"
DO_AAD = b"DaybreakSecurityScanner|digitalocean-pat|v1"
AWS_AAD = b"DaybreakSecurityScanner|aws-credentials|v1"
PROFILE_AAD_PREFIX = b"DaybreakSecurityScanner|provider-profile|v1|"

_DATA_DIR = Path(
    os.getenv("DAYBREAK_DATA_DIR", "").strip()
    or user_data_dir(APP_NAME, APP_AUTHOR)
)
_SECRET_FILE = _DATA_DIR / "openai_key.aesgcm.json"
_DO_SECRET_FILE = _DATA_DIR / "digitalocean_pat.aesgcm.json"
_AWS_SECRET_FILE = _DATA_DIR / "aws_credentials.aesgcm.json"
_MASTER_KEY_FILE = _DATA_DIR / "master_key.bin"
DEFAULT_VAULT_DB = _DATA_DIR / "daybreak-vault.sqlite3"
_VAULT_DB = DEFAULT_VAULT_DB
_VAULT_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,199}$")
_SETTING_KEY_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,99}$")
OS_KEYRING_SETTING = "security.os_keyring_enabled"


class SecureStoreError(RuntimeError):
    pass


class SecureVault:
    """Owner-only SQLite index with independently authenticated AES-GCM rows.

    SQLite organizes records and transactions; it is not treated as encryption.
    Every value is encrypted before it reaches SQLite, and the logical key is
    authenticated as AAD so ciphertext cannot be moved between records.
    """

    def __init__(self, path: Path | None = None):
        self.path = _VAULT_DB if path is None else Path(path)

    def _connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        db = sqlite3.connect(self.path, timeout=5)
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA journal_mode=DELETE")
        db.execute("PRAGMA secure_delete=ON")
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("CREATE TABLE IF NOT EXISTS vault_identity (id INTEGER PRIMARY KEY CHECK(id=1), "
                   "verifier BLOB NOT NULL CHECK(length(verifier)=32))")
        db.execute(
            "CREATE TABLE IF NOT EXISTS vault_records ("
            "record_key TEXT PRIMARY KEY, nonce BLOB NOT NULL CHECK(length(nonce)=12), "
            "ciphertext BLOB NOT NULL, media_type TEXT NOT NULL, "
            "created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, "
            "updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS app_settings ("
            "setting_key TEXT PRIMARY KEY, setting_value TEXT NOT NULL, "
            "updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"
        )
        db.execute(
            "INSERT OR IGNORE INTO app_settings(setting_key,setting_value) VALUES(?,?)",
            (OS_KEYRING_SETTING, "0"),
        )
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        return db

    def _read_connect(self) -> sqlite3.Connection:
        """Read encrypted rows without attempting schema writes or creating a DB."""
        if self.path.is_symlink():
            raise SecureStoreError("The local vault database cannot be a symbolic link.")
        db = sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
        db.execute("PRAGMA trusted_schema=OFF")
        return db

    @staticmethod
    def _key(value: str) -> str:
        value = value.strip().lower()
        if not _VAULT_KEY_RE.fullmatch(value) or ".." in value.split("/"):
            raise SecureStoreError("Vault record key has an invalid format.")
        return value

    @staticmethod
    def _aad(record_key: str) -> bytes:
        return b"DaybreakSecurityScanner|vault-record|v1|" + record_key.encode("utf-8")

    def put(self, record_key: str, value: bytes, *, media_type: str = "application/octet-stream") -> None:
        key = self._key(record_key)
        if not value or len(value) > 10 * 1024 * 1024:
            raise SecureStoreError("Vault values must be between 1 byte and 10 MiB.")
        if not media_type or len(media_type) > 120 or any(ord(c) < 32 for c in media_type):
            raise SecureStoreError("Vault media type has an invalid format.")
        nonce, ciphertext = encrypt_secret(value, aad=self._aad(key))
        with closing(self._connect()) as db, db:
            db.execute(
                "INSERT INTO vault_records(record_key,nonce,ciphertext,media_type) VALUES(?,?,?,?) "
                "ON CONFLICT(record_key) DO UPDATE SET nonce=excluded.nonce, "
                "ciphertext=excluded.ciphertext,media_type=excluded.media_type,updated_at=CURRENT_TIMESTAMP",
                (key, nonce, ciphertext, media_type),
            )

    def get(self, record_key: str) -> bytes | None:
        key = self._key(record_key)
        if not self.path.exists():
            return None
        with closing(self._read_connect()) as db:
            row = db.execute(
                "SELECT nonce,ciphertext FROM vault_records WHERE record_key=?", (key,)
            ).fetchone()
        return None if row is None else decrypt_secret(row[0], row[1], aad=self._aad(key))

    def delete(self, record_key: str) -> None:
        key = self._key(record_key)
        if self.path.exists():
            with closing(self._connect()) as db, db:
                db.execute("DELETE FROM vault_records WHERE record_key=?", (key,))

    def exists(self, record_key: str) -> bool:
        key = self._key(record_key)
        if not self.path.exists():
            return False
        with closing(self._read_connect()) as db:
            return db.execute(
                "SELECT 1 FROM vault_records WHERE record_key=?", (key,)
            ).fetchone() is not None

    def list_keys(self, prefix: str) -> list[str]:
        """List opaque logical keys without decrypting or exposing record values."""
        key = self._key(prefix)
        if not self.path.exists():
            return []
        with closing(self._read_connect()) as db:
            return [row[0] for row in db.execute(
                "SELECT record_key FROM vault_records WHERE substr(record_key,1,?)=? "
                "ORDER BY record_key", (len(key), key)
            )]

    def import_json(self, path: Path, *, record_key: str) -> dict[str, object]:
        """Validate and encrypt a JSON file without deleting or rewriting it."""
        source = Path(path)
        if source.is_symlink() or not source.is_file():
            raise SecureStoreError("JSON import requires an existing regular file.")
        if source.stat().st_size > 10 * 1024 * 1024:
            raise SecureStoreError("JSON import is limited to 10 MiB.")
        raw = source.read_bytes()
        try:
            json.loads(raw)
        except (UnicodeDecodeError, ValueError) as exc:
            raise SecureStoreError("JSON import is malformed.") from exc
        self.put(record_key, raw, media_type="application/json")
        return {"record_key": self._key(record_key), "bytes": len(raw), "source_preserved": True}

    @staticmethod
    def _setting_key(value: str) -> str:
        value = value.strip().lower()
        if not _SETTING_KEY_RE.fullmatch(value):
            raise SecureStoreError("Application setting key has an invalid format.")
        return value

    def get_setting(self, setting_key: str, default: str | None = None) -> str | None:
        key = self._setting_key(setting_key)
        with closing(self._connect()) as db, db:
            row = db.execute(
                "SELECT setting_value FROM app_settings WHERE setting_key=?", (key,)
            ).fetchone()
        return default if row is None else str(row[0])

    def set_setting(self, setting_key: str, setting_value: str) -> None:
        key = self._setting_key(setting_key)
        value = str(setting_value)
        if key == OS_KEYRING_SETTING:
            if value not in {"0", "1"} or self.path != _VAULT_DB:
                raise SecureStoreError("Keyring preferences require the application vault and a 0 or 1.")
            set_os_keyring_enabled(value == "1")
            return
        if len(value) > 4096 or "\x00" in value or any(ord(char) < 32 for char in value):
            raise SecureStoreError("Application setting value has an invalid format.")
        with closing(self._connect()) as db, db:
            db.execute(
                "INSERT INTO app_settings(setting_key,setting_value) VALUES(?,?) "
                "ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value,"
                "updated_at=CURRENT_TIMESTAMP",
                (key, value),
            )

    def list_settings(self) -> dict[str, str]:
        with closing(self._connect()) as db, db:
            return {
                str(key): str(value)
                for key, value in db.execute(
                    "SELECT setting_key,setting_value FROM app_settings ORDER BY setting_key"
                )
            }

    def open_row_writer(self) -> "VaultRowWriter":
        """Reuse a verified key and connection for a sequence of small rows."""
        return VaultRowWriter(self)


class VaultRowWriter:
    """Durable per-row AES-GCM writes without reopening the vault per value.

    Keep this object on one thread. Every put commits independently, and the
    owner must close it when finished. The master key exists only in process
    memory and is verified against the vault identity on construction.
    """

    def __init__(self, vault: SecureVault):
        self.vault = vault
        self.db = vault._connect()
        try:
            self.db.commit()
            self.cipher = AESGCM(_get_or_create_master_key())
        except Exception:
            self.db.close()
            raise

    def put(self, record_key: str, value: bytes, *,
            media_type: str = "application/octet-stream") -> None:
        key = self.vault._key(record_key)
        if not value or len(value) > 10 * 1024 * 1024:
            raise SecureStoreError("Vault values must be between 1 byte and 10 MiB.")
        if not media_type or len(media_type) > 120 or any(ord(c) < 32 for c in media_type):
            raise SecureStoreError("Vault media type has an invalid format.")
        nonce = os.urandom(12)
        ciphertext = self.cipher.encrypt(nonce, value, self.vault._aad(key))
        with self.db:
            self.db.execute(
                "INSERT INTO vault_records(record_key,nonce,ciphertext,media_type) VALUES(?,?,?,?) "
                "ON CONFLICT(record_key) DO UPDATE SET nonce=excluded.nonce, "
                "ciphertext=excluded.ciphertext,media_type=excluded.media_type,updated_at=CURRENT_TIMESTAMP",
                (key, nonce, ciphertext, media_type),
            )

    def get(self, record_key: str) -> bytes | None:
        key = self.vault._key(record_key)
        row = self.db.execute(
            "SELECT nonce,ciphertext FROM vault_records WHERE record_key=?", (key,)
        ).fetchone()
        if row is None:
            return None
        try:
            return self.cipher.decrypt(row[0], row[1], self.vault._aad(key))
        except (InvalidTag, ValueError, TypeError) as exc:
            raise SecureStoreError("Secret decryption or authentication failed.") from exc

    def close(self) -> None:
        self.db.close()


def _vault() -> SecureVault:
    return SecureVault(_VAULT_DB)


def get_app_setting(setting_key: str, default: str | None = None) -> str | None:
    """Read a non-secret application preference from the shared SQLite vault."""
    return _vault().get_setting(setting_key, default)


def set_app_setting(setting_key: str, setting_value: str) -> None:
    """Persist a non-secret application preference for GUI and CLI consumers."""
    _vault().set_setting(setting_key, setting_value)


def list_app_settings() -> dict[str, str]:
    return _vault().list_settings()


def os_keyring_enabled() -> bool:
    """Fail closed to the local file vault; OS keyring access is opt-in only."""
    try:
        return get_app_setting(OS_KEYRING_SETTING, "0") == "1"
    except (OSError, sqlite3.Error, SecureStoreError):
        return False


def set_os_keyring_enabled(enabled: bool) -> None:
    _get_or_create_master_key(switch_to=enabled)


def _record_key(path: Path) -> str:
    mapping = {
        _SECRET_FILE: "credential/openai",
        _DO_SECRET_FILE: "credential/digitalocean",
        _AWS_SECRET_FILE: "credential/aws",
    }
    try:
        return mapping[path]
    except KeyError as exc:
        raise SecureStoreError("Unknown legacy credential path.") from exc


def _chmod_private(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        # Windows ACLs are handled by the user profile + credential vault.
        pass


def _load_file_vault_key() -> bytes | None:
    if _MASTER_KEY_FILE.is_symlink():
        raise SecureStoreError("The local vault key cannot be a symbolic link.")
    if not _MASTER_KEY_FILE.exists():
        return None
    try:
        key = _MASTER_KEY_FILE.read_bytes()
    except OSError as exc:
        raise SecureStoreError("Local credential vault could not be read.") from exc
    if len(key) != 32:
        raise SecureStoreError("Local credential vault key has an invalid length.")
    return key


def _create_file_vault_key(key: bytes) -> None:
    """Create an owner-only local master key without a plaintext-key race."""
    _MASTER_KEY_FILE.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(_MASTER_KEY_FILE.parent, 0o700)
    except OSError:
        pass
    try:
        fd = os.open(_MASTER_KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        existing = _load_file_vault_key()
        if existing != key:
            raise SecureStoreError("Another local vault key already exists.")
        return
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(key)
            handle.flush()
            os.fsync(handle.fileno())
        _chmod_private(_MASTER_KEY_FILE)
    except Exception:
        try:
            _MASTER_KEY_FILE.unlink()
        except OSError:
            pass
        raise


def _read_keyring_key() -> bytes | None:
    try:
        encoded = keyring.get_password(KEYRING_SERVICE, KEYRING_ACCOUNT)
    except Exception as exc:
        raise SecureStoreError("Desktop keyring unavailable. Unlock it and retry.") from exc
    if encoded is None:
        return None
    try:
        key = base64.b64decode(encoded, altchars=b"-_", validate=True)
    except (TypeError, ValueError) as exc:
        raise SecureStoreError("Stored keyring key is corrupted.") from exc
    if len(key) != 32:
        raise SecureStoreError("Stored keyring key has an invalid length.")
    return key


def _install_keyring_key(key: bytes) -> None:
    # Never overwrite a key left by another installation or an interrupted migration.
    existing = _read_keyring_key()
    if existing is None:
        try:
            keyring.set_password(KEYRING_SERVICE, KEYRING_ACCOUNT,
                                 base64.urlsafe_b64encode(key).decode("ascii"))
        except Exception as exc:
            raise SecureStoreError("Could not save the master key to the desktop keyring.") from exc
        existing = _read_keyring_key()
    if existing is None or not hmac.compare_digest(existing, key):
        raise SecureStoreError("The desktop keyring does not match this vault. No setting changed.")


def _legacy_sample(db: sqlite3.Connection) -> tuple[bytes, bytes, bytes] | None:
    """Check an existing envelope before pinning the identity of a pre-upgrade vault."""
    row = db.execute("SELECT nonce,ciphertext,record_key FROM vault_records LIMIT 1").fetchone()
    if row:
        return row[0], row[1], SecureVault._aad(row[2])

    def profile(connection):
        if connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='profiles'").fetchone():
            return connection.execute("SELECT nonce,ciphertext FROM profiles WHERE id=1").fetchone()

    row = profile(db)
    legacy = _VAULT_DB.with_name("providers.sqlite3")
    if not row and legacy.is_file():
        with closing(sqlite3.connect(legacy.resolve().as_uri() + "?mode=ro", uri=True)) as old:
            old.execute("PRAGMA trusted_schema=OFF")
            row = profile(old)
    if row:
        return row[0], row[1], PROFILE_AAD_PREFIX + b"1"
    for path, aad in ((_SECRET_FILE, AAD), (_DO_SECRET_FILE, DO_AAD), (_AWS_SECRET_FILE, AWS_AAD)):
        if path.parent == _VAULT_DB.parent and path.is_file():
            try:
                obj = json.loads(path.read_bytes())
                return base64.urlsafe_b64decode(obj["nonce"]), base64.urlsafe_b64decode(obj["ciphertext"]), aad
            except (TypeError, ValueError, KeyError) as exc:
                raise SecureStoreError("Could not verify a legacy credential envelope.") from exc
    return None


def _read_existing_master_key() -> bytes:
    """Verify an existing key without mutating the vault during a read."""
    try:
        with closing(_vault()._read_connect()) as db:
            mode = db.execute("SELECT setting_value FROM app_settings WHERE setting_key=?",
                              (OS_KEYRING_SETTING,)).fetchone()
            if not mode or mode[0] not in {"0", "1"}:
                raise SecureStoreError("The vault storage preference is unreadable.")
            local = _load_file_vault_key()
            remote = _read_keyring_key() if mode[0] == "1" and local is None else None
            key = local or remote
            if key is None:
                raise SecureStoreError("Vault key unavailable. Restore the original key or unlock the keyring.")
            pinned = db.execute("SELECT verifier FROM vault_identity WHERE id=1").fetchone()
            verifier = hmac.digest(key, b"DaybreakSecurityScanner|vault-identity|v1", "sha256")
            if pinned:
                if not hmac.compare_digest(pinned[0], verifier):
                    raise SecureStoreError("The available key does not match this vault. Restore the original key.")
            else:
                sample = _legacy_sample(db)
                if sample:
                    try:
                        AESGCM(key).decrypt(*sample)
                    except (InvalidTag, ValueError, TypeError) as exc:
                        raise SecureStoreError("The original vault key could not be verified.") from exc
            return key
    except (OSError, sqlite3.Error) as exc:
        raise SecureStoreError("Could not read the vault.") from exc


def _get_or_create_master_key(*, allow_create: bool = True, switch_to: bool | None = None) -> bytes:
    """Serialize first use and migration across processes. Reads never mint a key."""
    if not allow_create and switch_to is None:
        return _read_existing_master_key()
    try:
        with closing(_vault()._connect()) as db, db:
            db.commit()
            db.execute("BEGIN IMMEDIATE")
            mode = db.execute("SELECT setting_value FROM app_settings WHERE setting_key=?",
                              (OS_KEYRING_SETTING,)).fetchone()
            if not mode or mode[0] not in {"0", "1"}:
                raise SecureStoreError("The vault storage preference is unreadable.")
            enabled = mode[0] == "1"
            target = enabled if switch_to is None else switch_to
            local = _load_file_vault_key()
            # A mirrored file can still be used offline. Only explicit opt-in
            # or an existing keyring-only vault should contact the OS service.
            remote = _read_keyring_key() if (enabled and local is None) or switch_to is True else None
            if local and remote and not hmac.compare_digest(local, remote):
                raise SecureStoreError("Local and desktop keys differ. Both keys have been preserved.")
            key = local or remote
            pinned = db.execute("SELECT verifier FROM vault_identity WHERE id=1").fetchone()
            sample = None if pinned else _legacy_sample(db)
            if key is None:
                if pinned or sample or not allow_create:
                    raise SecureStoreError("Vault key unavailable. Restore the original key or unlock the keyring.")
                key = AESGCM.generate_key(bit_length=256)
            verifier = hmac.digest(key, b"DaybreakSecurityScanner|vault-identity|v1", "sha256")
            if pinned and not hmac.compare_digest(pinned[0], verifier):
                raise SecureStoreError("The available key does not match this vault. Restore the original key.")
            if sample:
                try:
                    AESGCM(key).decrypt(*sample)
                except (InvalidTag, ValueError, TypeError) as exc:
                    raise SecureStoreError("The original vault key could not be verified.") from exc
            if target and remote is None and (switch_to is True or not local):
                _install_keyring_key(key)
            elif not target and local is None:
                _create_file_vault_key(key)
                if _load_file_vault_key() != key:
                    raise SecureStoreError("Could not verify the local key. Storage mode unchanged.")
            if not pinned:
                db.execute("INSERT INTO vault_identity VALUES(1,?)", (verifier,))
            if switch_to is not None:
                db.execute("UPDATE app_settings SET setting_value=?,updated_at=CURRENT_TIMESTAMP "
                           "WHERE setting_key=?", ("1" if target else "0", OS_KEYRING_SETTING))
            return key
    except (OSError, sqlite3.Error) as exc:
        raise SecureStoreError("Could not access the vault. Storage mode unchanged.") from exc


def encrypt_secret(plaintext: bytes, *, aad: bytes) -> tuple[bytes, bytes]:
    """Encrypt an application secret with the OS-vault-backed master key."""
    if not plaintext or not aad:
        raise SecureStoreError("Secret plaintext and authenticated context are required.")
    nonce = os.urandom(12)
    return nonce, AESGCM(_get_or_create_master_key()).encrypt(nonce, plaintext, aad)


def decrypt_secret(nonce: bytes, ciphertext: bytes, *, aad: bytes) -> bytes:
    """Decrypt an application secret, rejecting tampering or context substitution."""
    if len(nonce) != 12 or not ciphertext or not aad:
        raise SecureStoreError("Encrypted secret has an invalid format.")
    key = _get_or_create_master_key(allow_create=False)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except (InvalidTag, ValueError, TypeError) as exc:
        raise SecureStoreError("Secret decryption or authentication failed.") from exc


def vault_hmac(purpose: bytes, value: bytes) -> bytes:
    """Domain-separated keyed digest for private, rebuildable search features."""
    if not purpose or not value:
        raise SecureStoreError("Keyed digest requires a purpose and value.")
    return hmac.new(_get_or_create_master_key(), purpose + b"\x00" + value, hashlib.sha256).digest()


def _save_secret(value: str, path: Path, aad: bytes, label: str) -> None:
    value = value.strip()
    if not value:
        raise SecureStoreError(f"{label} is empty.")
    if len(value) > 16384 or "\x00" in value:
        raise SecureStoreError(f"{label} has an invalid format.")
    _vault().put(_record_key(path), value.encode("utf-8"), media_type="text/plain; charset=utf-8")


def _load_secret(path: Path, aad: bytes, label: str) -> str | None:
    stored = _vault().get(_record_key(path))
    if stored is not None:
        try:
            return stored.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SecureStoreError(f"Encrypted {label} record is corrupted.") from exc
    if not path.exists():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        if payload.get("version") != 1:
            raise SecureStoreError("Unsupported encrypted-key format.")
        nonce = base64.urlsafe_b64decode(payload["nonce"])
        ciphertext = base64.urlsafe_b64decode(payload["ciphertext"])
    except SecureStoreError:
        raise
    except Exception as exc:
        raise SecureStoreError(f"Encrypted {label} file is corrupted.") from exc
    if len(nonce) != 12:
        raise SecureStoreError(f"Encrypted {label} nonce is invalid.")
    try:
        plaintext = decrypt_secret(nonce, ciphertext, aad=aad)
        value = plaintext.decode("utf-8")
        # Non-destructive one-time migration. The legacy envelope remains in
        # place until the operator explicitly forgets the credential.
        _save_secret(value, path, aad, label)
        return value
    except SecureStoreError:
        raise
    except Exception as exc:
        raise SecureStoreError(
            f"{label} decryption failed. The ciphertext or vault key may have changed."
        ) from exc


def save_api_key(api_key: str) -> None:
    if not api_key.strip():
        raise SecureStoreError("API key is empty.")
    _save_secret(api_key, _SECRET_FILE, AAD, "API key")


def load_api_key() -> str | None:
    return _load_secret(_SECRET_FILE, AAD, "API key")


def forget_api_key() -> None:
    _vault().delete("credential/openai")
    if _SECRET_FILE.exists():
        _SECRET_FILE.unlink()


def has_saved_key() -> bool:
    return _vault().exists("credential/openai") or _SECRET_FILE.exists()


def save_digitalocean_pat(token: str) -> None:
    _save_secret(token, _DO_SECRET_FILE, DO_AAD, "DigitalOcean PAT")


def load_digitalocean_pat() -> str | None:
    return _load_secret(_DO_SECRET_FILE, DO_AAD, "DigitalOcean PAT")


def forget_digitalocean_pat() -> None:
    _vault().delete("credential/digitalocean")
    if _DO_SECRET_FILE.exists():
        _DO_SECRET_FILE.unlink()


def has_saved_digitalocean_pat() -> bool:
    return _vault().exists("credential/digitalocean") or _DO_SECRET_FILE.exists()


def save_aws_credentials(
    access_key_id: str,
    secret_access_key: str,
    session_token: str = "",
    region: str = "us-east-1",
) -> None:
    access_key_id = access_key_id.strip()
    secret_access_key = secret_access_key.strip()
    session_token = session_token.strip()
    region = region.strip().lower()
    if not (16 <= len(access_key_id) <= 128 and access_key_id.isalnum()):
        raise SecureStoreError("AWS access key ID has an invalid format.")
    if not (20 <= len(secret_access_key) <= 256) or "\x00" in secret_access_key:
        raise SecureStoreError("AWS secret access key has an invalid format.")
    if len(session_token) > 8192 or "\x00" in session_token:
        raise SecureStoreError("AWS session token has an invalid format.")
    if not re.fullmatch(r"[a-z0-9-]{1,64}", region):
        raise SecureStoreError("AWS region has an invalid format.")
    payload = json.dumps({
        "access_key_id": access_key_id,
        "secret_access_key": secret_access_key,
        "session_token": session_token,
        "region": region,
    }, separators=(",", ":"))
    _save_secret(payload, _AWS_SECRET_FILE, AWS_AAD, "AWS credentials")


def load_aws_credentials() -> dict[str, str] | None:
    raw = _load_secret(_AWS_SECRET_FILE, AWS_AAD, "AWS credentials")
    if raw is None:
        return None
    try:
        value = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise SecureStoreError("Encrypted AWS credential record is corrupted.") from exc
    required = ("access_key_id", "secret_access_key", "session_token", "region")
    if not isinstance(value, dict) or not all(isinstance(value.get(key), str) for key in required):
        raise SecureStoreError("Encrypted AWS credential record has an invalid format.")
    return {key: value[key] for key in required}


def forget_aws_credentials() -> None:
    _vault().delete("credential/aws")
    if _AWS_SECRET_FILE.exists():
        _AWS_SECRET_FILE.unlink()


def has_saved_aws_credentials() -> bool:
    return _vault().exists("credential/aws") or _AWS_SECRET_FILE.exists()


def _save_platform_credentials(record_key: str, values: dict[str, str]) -> None:
    clean = {}
    for key, value in values.items():
        value = value.strip()
        if not value or len(value) > 8192 or "\x00" in value:
            raise SecureStoreError(f"{key.replace('_', ' ').title()} has an invalid format.")
        clean[key] = value
    _vault().put(
        record_key,
        json.dumps(clean, separators=(",", ":")).encode("utf-8"),
        media_type="application/json",
    )


def _load_platform_credentials(record_key: str, required: tuple[str, ...]) -> dict[str, str] | None:
    raw = _vault().get(record_key)
    if raw is None:
        return None
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, ValueError) as exc:
        raise SecureStoreError("Encrypted platform credential record is corrupted.") from exc
    if not isinstance(value, dict) or not all(isinstance(value.get(key), str) for key in required):
        raise SecureStoreError("Encrypted platform credential record has an invalid format.")
    return {key: value[key] for key in required}


def save_hackerone_credentials(identifier: str, token: str) -> None:
    _save_platform_credentials(
        "credential/hackerone", {"identifier": identifier, "token": token}
    )


def load_hackerone_credentials() -> dict[str, str] | None:
    return _load_platform_credentials("credential/hackerone", ("identifier", "token"))


def forget_hackerone_credentials() -> None:
    _vault().delete("credential/hackerone")


def has_saved_hackerone_credentials() -> bool:
    return _vault().exists("credential/hackerone")


def save_bugcrowd_credentials(token: str) -> None:
    _save_platform_credentials("credential/bugcrowd", {"token": token})


def load_bugcrowd_credentials() -> dict[str, str] | None:
    return _load_platform_credentials("credential/bugcrowd", ("token",))


def forget_bugcrowd_credentials() -> None:
    _vault().delete("credential/bugcrowd")


def has_saved_bugcrowd_credentials() -> bool:
    return _vault().exists("credential/bugcrowd")


def save_platform_snapshot(platform: str, payload: object) -> str:
    """Seal a read-only platform response; raw API data never enters LanceDB."""
    platform = platform.strip().lower()
    if not re.fullmatch(r"[a-z0-9_-]{1,40}", platform):
        raise SecureStoreError("Platform snapshot name has an invalid format.")
    try:
        raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise SecureStoreError("Platform snapshot is not JSON serializable.") from exc
    record_key = f"snapshot/{platform}/latest"
    _vault().put(record_key, raw, media_type="application/json")
    return record_key


def load_platform_snapshot(platform: str) -> object | None:
    platform = platform.strip().lower()
    if not re.fullmatch(r"[a-z0-9_-]{1,40}", platform):
        raise SecureStoreError("Platform snapshot name has an invalid format.")
    raw = _vault().get(f"snapshot/{platform}/latest")
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except (UnicodeDecodeError, ValueError) as exc:
        raise SecureStoreError("Encrypted platform snapshot is corrupted.") from exc
