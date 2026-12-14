# Credential setup

Daybreak supports three credential sources. They are not interchangeable.

## Preferred: encrypted Daybreak vault

Open **11 · Settings → Service credentials** and use the provider-specific
dialog. Daybreak encrypts the credential before storing it in the local SQLite
vault. This is the preferred method on the managed desktop.

### OpenAI

Enter the API key under **OpenAI**. The standard environment equivalent is:

```text
OPENAI_API_KEY
```

Use a project key limited to the required models and budget. A saved key means
only that encrypted material exists; use **Check connections** to verify live
authentication and model access.

### DigitalOcean

Enter the personal access token under **DigitalOcean**. The standard environment
equivalent is:

```text
DIGITAL_OCEAN_PAT
```

Use a scoped token where possible. DigitalOcean must not be used for security
research without the provider's prior written authorization.

### AWS

Enter all values together under **AWS Identity**:

- Access key ID
- Secret access key
- Session token, only when temporary credentials include one
- Region, normally `us-east-1`

The standard environment equivalents are:

```text
AWS_ACCESS_KEY_ID
AWS_SECRET_ACCESS_KEY
AWS_SESSION_TOKEN
AWS_REGION
```

Use temporary IAM Identity Center credentials or an assumed role. Daybreak's
read-only identity check calls regional STS `GetCallerIdentity`. Verify the ARN
is the intended user or role before any resource operation.

### HackerOne

Enter:

```text
HACKERONE_API_IDENTIFIER
HACKERONE_API_TOKEN
```

The connector is read-only. Program visibility and structured scopes depend on
the authenticated account.

### Bugcrowd

Enter:

```text
BUGCROWD_API_TOKEN
```

Researcher API availability varies by grant. Failure to access the submissions
endpoint is not treated as permission to scrape another interface.

## Process environment variables

Environment variables are useful for CI or a short-lived terminal. Avoid shell
history. For example, use a protected environment manager or a silent prompt
rather than writing an export command containing the value.

Daybreak reads the standard names shown above. It does not use the nonstandard
AWS names `AWS_ACCESS_KEY` or `AWS_ACCESS_SECRET_KEY`.

## Managed HTTP/network secrets

Codex Cloud HTTP secrets are proxy-bound placeholders. They work when the
credential can be substituted directly into an HTTPS request to its allowed
domain, such as a bearer token.

They do **not** work for AWS SigV4. SigV4 requires Daybreak to possess the raw
secret locally to derive the signing key. A proxy placeholder produces
`SignatureDoesNotMatch` even when the underlying AWS secret is valid. Save AWS
credentials in the encrypted Daybreak vault or use standard local process
variables.

## Where credentials are stored

On this managed workspace the vault is:

```text
/workspace/.daybreak-runtime/daybreak-vault.sqlite3
```

The database and its master key are ignored by Git. Do not copy either into the
repository, screenshots, reports, or model context. Deleting a vault record from
the GUI removes Daybreak's copy; it does not revoke the provider credential.
Revoke or rotate at the provider as well.

Daybreak defaults to an owner-only local master-key file so a CLI-based Debian or
Chromebook container does not repeatedly ask to unlock a desktop keyring. The
non-secret `security.os_keyring_enabled` preference is stored in the SQLite
`app_settings` table. Change it with **Settings → Credential vault behavior**;
leave it disabled when no usable desktop keyring is configured. Credential values
remain AES-GCM encrypted either way.

## Troubleshooting

- **Offline/local only:** use the live connection check. The footer distinguishes
  local evidence mode from provider readiness.
- **AWS credentials not configured:** confirm the GUI and test command use the
  same `DAYBREAK_DATA_DIR`.
- **AWS SignatureDoesNotMatch:** check for HTTP-secret placeholders, swapped
  fields, whitespace, the session token, region, and system time.
- **Model not found:** use an exact model ID provisioned to the API project.
- **Credential saved but unavailable:** inspect vault/key permissions and avoid
  changing `HOME` or `DAYBREAK_DATA_DIR` between launch methods.
- **Desktop keyring popup:** cancel any dialog left by an older process, then keep
  **Use the desktop OS keyring** disabled under **Credential vault behavior**.
