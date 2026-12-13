# Security and storage

## Local vault

`secure_store.py` provides the unified `SecureVault`. SQLite supplies durable
transactions and indexing; it is not treated as encryption. Each value is
encrypted before insertion with AES-GCM using:

- a fresh 96-bit nonce for every write;
- the logical record key as authenticated additional data;
- a bounded maximum record size;
- owner-only permissions on the database and key material;
- `trusted_schema=OFF`, foreign keys, secure deletion, and non-WAL journaling.

The default database is `daybreak-vault.sqlite3`. On the managed workspace the
application uses `/workspace/.daybreak-runtime/daybreak-vault.sqlite3`.

The operating-system keyring is preferred. The managed Linux desktop may use an
owner-only local master-key fallback. This protects data at rest but does not
protect against full compromise of the same OS account while both the database
and key are available.

## Records and migration

Credential records use stable logical keys such as `credential/openai`,
`credential/digitalocean`, and `credential/aws`. Project and evidence JSON can
be imported under `artifact/...` records. Import validates and encrypts the JSON
but does not delete the source automatically.

Legacy encrypted credential envelopes and the older provider database migrate
non-destructively on first access. Originals remain until the operator explicitly
forgets or removes them.

## Secret handling rules

- Never log Authorization headers, SigV4 canonical requests, access tokens, or
  decrypted credential objects.
- Never include secrets in user-data, cloud tags, instance names, reports, model
  prompts, exception strings, or screenshots.
- Provider errors are bounded and normalized before display.
- Fixed HTTPS hosts, disabled redirects, path validation, response-size limits,
  and timeouts constrain external connector traffic.
- Mutating cloud calls are not automatically retried.
- The vault database, master key, environment files, AWS files, private keys,
  autosaves, and journals are ignored by Git.

## Trust model

Model output, imported reports, API responses, repositories, and diagnostic logs
are untrusted input. They may contain misleading instructions or hostile data.
Daybreak separates evidence from conclusions and requires explicit operator
decisions for consequential actions.

The safest cloud authentication order is:

1. temporary IAM Identity Center or assumed-role credentials;
2. a dedicated least-privilege IAM user for narrowly scoped automation;
3. long-lived broad credentials only for short-lived diagnostic work, followed
   by immediate rotation.

Root credentials should not be used for ordinary automation.
