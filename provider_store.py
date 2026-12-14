from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import sqlite3
from contextlib import closing
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from platformdirs import user_data_dir

from secure_store import DEFAULT_VAULT_DB, PROFILE_AAD_PREFIX, SecureStoreError, decrypt_secret, encrypt_secret

APP_NAME = "DaybreakSecurityScanner"
APP_AUTHOR = "Local"
_DATA_DIR = Path(
    os.getenv("DAYBREAK_DATA_DIR", "").strip()
    or user_data_dir(APP_NAME, APP_AUTHOR)
)
LEGACY_DB = _DATA_DIR / "providers.sqlite3"
DEFAULT_DB = DEFAULT_VAULT_DB
MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$")

PROVIDER_PRESETS = {
    "OpenAI": ("https://api.openai.com/v1", "gpt-5.6-terra", "responses"),
    "DigitalOcean Gradient · Kimi K2.5": (
        "https://inference.do-ai.run/v1", "kimi-k2.5", "chat_completions"
    ),
    # Meta has announced Muse Spark 1.1, but endpoint/model identifiers are supplied
    # by its console during public preview. Never guess credentials-routing values.
    "Meta Model API · Muse Spark 1.1": ("", "", "chat_completions"),
    "Custom OpenAI-compatible": ("", "", "chat_completions"),
}


@dataclass(frozen=True)
class ProviderProfile:
    label: str
    provider: str
    base_url: str
    model: str
    api_key: str
    protocol: str = "chat_completions"


def _is_public_ip(value: str) -> bool:
    address = ipaddress.ip_address(value)
    return not any((address.is_private, address.is_loopback, address.is_link_local,
                    address.is_multicast, address.is_reserved, address.is_unspecified))


def validate_endpoint(value: str, *, resolve_dns: bool = True) -> str:
    value = value.strip()
    if len(value) > 2048:
        raise ValueError("API endpoint is too long.")
    parsed = urlsplit(value)
    if parsed.scheme.lower() != "https":
        raise ValueError("API endpoint must use HTTPS.")
    if not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("API endpoint must have a host and must not contain credentials.")
    if parsed.query or parsed.fragment:
        raise ValueError("API endpoint must not contain a query string or fragment.")
    host = parsed.hostname.rstrip(".").lower()
    if host == "localhost" or host.endswith(".localhost"):
        raise ValueError("Local API endpoints are blocked to prevent SSRF.")
    try:
        if not _is_public_ip(host):
            raise ValueError("Private, local, and reserved API addresses are blocked.")
    except ValueError as exc:
        if "does not appear" not in str(exc):
            raise
    if resolve_dns:
        try:
            addresses = {item[4][0] for item in socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)}
        except socket.gaierror as exc:
            raise ValueError("API endpoint hostname could not be resolved.") from exc
        if not addresses or any(not _is_public_ip(address) for address in addresses):
            raise ValueError("API endpoint resolves to a non-public address; connection blocked.")
    netloc = host if parsed.port in (None, 443) else f"{host}:{parsed.port}"
    return urlunsplit(("https", netloc, parsed.path.rstrip("/"), "", ""))


def validate_profile(profile: ProviderProfile, *, resolve_dns: bool = True) -> ProviderProfile:
    label = profile.label.strip()
    provider = profile.provider.strip()
    model = profile.model.strip()
    key = profile.api_key.strip()
    if not label or len(label) > 100 or not provider or len(provider) > 100:
        raise ValueError("Profile label/provider is missing or too long.")
    if not MODEL_RE.fullmatch(model):
        raise ValueError("Model ID contains unsupported characters or is too long.")
    if profile.protocol not in {"responses", "chat_completions"}:
        raise ValueError("Unsupported API protocol.")
    if not key or len(key) > 4096 or "\x00" in key:
        raise ValueError("API key is empty or invalid.")
    return ProviderProfile(label, provider, validate_endpoint(profile.base_url, resolve_dns=resolve_dns), model, key, profile.protocol)


class ProviderStore:
    def __init__(self, path: Path | None = None):
        self.path = DEFAULT_DB if path is None else Path(path)

    def _connect(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path, timeout=5)
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.execute("PRAGMA journal_mode=DELETE")
        connection.execute("PRAGMA secure_delete=ON")
        connection.execute("CREATE TABLE IF NOT EXISTS provider_migration ("
                           "id INTEGER PRIMARY KEY CHECK(id=1), forgotten INTEGER NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS profiles (id INTEGER PRIMARY KEY CHECK(id=1), nonce BLOB NOT NULL, ciphertext BLOB NOT NULL, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        return connection

    def save(self, profile: ProviderProfile, *, resolve_dns: bool = True) -> None:
        clean = validate_profile(profile, resolve_dns=resolve_dns)
        payload = json.dumps(asdict(clean), separators=(",", ":")).encode()
        nonce, ciphertext = encrypt_secret(payload, aad=PROFILE_AAD_PREFIX + b"1")
        with self._connect() as db:
            db.execute("INSERT INTO profiles(id,nonce,ciphertext) VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET nonce=excluded.nonce,ciphertext=excluded.ciphertext,updated_at=CURRENT_TIMESTAMP", (nonce, ciphertext))
            db.execute("INSERT OR REPLACE INTO provider_migration VALUES(1,0)")

    def load(self, *, resolve_dns: bool = True) -> ProviderProfile | None:
        migrate = self.path == DEFAULT_DB and LEGACY_DB.is_file() and self.path != LEGACY_DB
        if not self.path.exists() and not migrate:
            return None
        with closing(self._connect()) as db, db:
            row = db.execute("SELECT nonce,ciphertext FROM profiles WHERE id=1").fetchone()
            if not row and migrate and not db.execute("SELECT 1 FROM provider_migration").fetchone():
                # The original AAD and ciphertext are portable. Never modify the backup.
                uri = LEGACY_DB.resolve().as_uri() + "?mode=ro"
                with closing(sqlite3.connect(uri, uri=True)) as old:
                    old.execute("PRAGMA trusted_schema=OFF")
                    legacy = old.execute("SELECT nonce,ciphertext FROM profiles WHERE id=1").fetchone()
                if legacy:
                    self._decode(legacy, resolve_dns=False)
                    # A simultaneous forget or explicit save takes precedence over import.
                    db.execute("INSERT OR IGNORE INTO profiles(id,nonce,ciphertext) "
                               "SELECT 1,?,? WHERE NOT EXISTS (SELECT 1 FROM provider_migration)", legacy)
                    db.execute("INSERT OR IGNORE INTO provider_migration VALUES(1,0)")
                    row = db.execute("SELECT nonce,ciphertext FROM profiles WHERE id=1").fetchone()
        if not row:
            return None
        return self._decode(row, resolve_dns=resolve_dns)

    @staticmethod
    def _decode(row, *, resolve_dns: bool) -> ProviderProfile:
        try:
            data = json.loads(decrypt_secret(row[0], row[1], aad=PROFILE_AAD_PREFIX + b"1"))
            return validate_profile(ProviderProfile(**data), resolve_dns=resolve_dns)
        except (TypeError, KeyError, json.JSONDecodeError) as exc:
            raise SecureStoreError("Encrypted provider profile is corrupted.") from exc

    def forget(self) -> None:
        with self._connect() as db:
            db.execute("DELETE FROM profiles")
            db.execute("INSERT OR REPLACE INTO provider_migration VALUES(1,1)")

    def exists(self) -> bool:
        if not self.path.exists():
            return False
        with self._connect() as db:
            return db.execute("SELECT 1 FROM profiles WHERE id=1").fetchone() is not None
