# Daybreak operator guide

## Start the application

From the repository root:

```sh
source .venv-gui/bin/activate
python main.py --studio
```

Use `.venv/bin/python` for headless tests and `.venv-gui/bin/python` for the
native desktop where the two environments differ.

On the managed cloud desktop, Daybreak pins its data directory to:

```text
/workspace/.daybreak-runtime
```

This directory is ignored by Git and contains the encrypted vault and generated
runtime records.

## Recommended workflow

1. **Operations** — verify local tools and provider readiness. A configured
   credential is not proof that a request succeeds; use the provider check.
2. **Atlas** — import a report or project, then inspect evidence paths and
   candidate relationships.
3. **Budget** — set token and review limits before model-assisted work.
4. **Context** — select only the files and evidence required for the question.
5. **Capture** — preserve exact observations, hashes, commands, and uncertainty.
6. **Orchestra** — run bounded Scout/Challenger exchanges. Treat output as
   untrusted analysis until independently verified.
7. **Muse** — plan a focused review and compare evidence.
8. **Infinity Loop** — use explicit turn limits, stop conditions, and operator
   continuation decisions.
9. **Chronicle** — review the event trail and decisions.
10. **Reports** — export a secret-free result suitable for review.
11. **Settings** — manage credentials, models, provider settings, and appearance.

## Credential setup

Open **Settings → Service credentials**. Credentials saved here are encrypted
before they enter SQLite. Do not paste secrets into reports, model prompts,
project JSON, source code, shell history, or Git.

AWS uses these logical fields:

- Access key ID
- Secret access key
- Optional session token
- Region, normally `us-east-1`

Equivalent standard process variables are `AWS_ACCESS_KEY_ID`,
`AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, and `AWS_REGION`. Managed HTTP
secret placeholders cannot be used for AWS SigV4 because signing requires the
actual secret locally. Prefer temporary IAM Identity Center credentials.

## Validation commands

```sh
.venv/bin/python -m unittest
.venv/bin/python -m py_compile main.py app.py secure_store.py provider_store.py kvmctf_lab.py
git diff --check
python main.py --studio --self-test
```

Run the application self-scan after meaningful changes. Review every result;
entropy and pattern matches are leads, not confirmed vulnerabilities.

## Recovery

- If the GUI and shell appear to use different credentials, confirm both use the
  same `DAYBREAK_DATA_DIR`.
- If a model shows offline, verify the provider check rather than inferring state
  from the presence of a saved key.
- If the GUI renders with classic blocky Tk widgets, start `main.py --studio`
  from `.venv-gui`; do not start a legacy entry point.
- If an operation is interrupted, inspect Chronicle and the provider console
  before retrying a mutation. Daybreak does not automatically retry mutations.
