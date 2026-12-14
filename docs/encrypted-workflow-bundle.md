# Encrypted local workflow bundle

`workflow_vault.py` is the public bootstrap. AWS workflow Python modules and
shell templates are stored in the local `daybreak-vault.sqlite3` as chunked,
individually authenticated AES-GCM artifacts. An encrypted manifest binds each
allowlisted name to one artifact ID, logical path, and SHA-256 digest. The
bootstrap loads Python from authenticated bytes in memory and returns shell
template bytes without writing a plaintext file. Vault presence and a valid
manifest do not authorize an AWS launch or a POC verdict.

The encrypted manifest also holds the private module names, source paths, and
allowed CLI methods. The public bootstrap lists none of those names. The
bundle contains the managed node, warm scheduler, failure repair, validation
controller, harness build and review, admission, runner, and their shell
templates.
Public callers use a generic capability alias through
`load_private_capability(ALIAS)` or `run_private_capability(ALIAS, args)`.
The alias binding is authenticated in the same encrypted manifest.

## First migration

On a legacy private checkout that still has the allowlisted source files, stop
the validation services and confirm AWS cleanup before migrating:

```sh
.venv/bin/python workflow_vault.py migrate --source-root .
.venv/bin/python workflow_vault.py status
```

Migration creates the first bundle only and copies source; it never deletes the
originals or overwrites an existing manifest. Check the reported manifest
digest and a read-only vault CLI help invocation before removing checkout copies. The scheduler service and lane
controller entrypoints must call `workflow_vault.py run MODULE [args]`. Existing
candidate artifacts and encrypted JSON/JSONL receipts occupy separate vault
namespaces from the workflow bundle.

A fresh public checkout has no private workflow source. Restore the local vault
and its master key through the owner-approved private backup path before using
private entrypoints; a public checkout cannot reconstruct them.

## In-memory repair or private module update

Read the exact current digest and source hash from authenticated metadata. The
agent interface takes source bytes through stdin only:

```sh
.venv/bin/python workflow_vault.py agent list --query SCHEDULER
.venv/bin/python workflow_vault.py agent history module:MODULE --limit 20
.venv/bin/python workflow_vault.py agent read module:MODULE \
  --expected-source-sha256 CURRENT_SOURCE_SHA256 --stdout
trusted-source-producer | .venv/bin/python workflow_vault.py agent save module:MODULE \
  --expected-manifest-sha256 CURRENT_MANIFEST_SHA256 \
  --expected-source-sha256 CURRENT_SOURCE_SHA256 --stdin
.venv/bin/python workflow_vault.py agent run module:MODULE \
  --expected-source-sha256 CURRENT_SOURCE_SHA256 --timeout-seconds 900 -- --help
```

`agent read` emits source only when `--stdout` is explicit and reports the
authenticated version and manifest hashes on stderr. `agent save` accepts at
most 8 MiB of Python or 32 KiB of shell, compiles or checks syntax, takes an
owner-only local update lock, compares both expected hashes, encrypts the new
artifact, and publishes the new manifest last. It reports hashes and IDs only.
A stale digest or failed write leaves the previous manifest active. Register a
new private module with `--private-entrypoint none`, `main`, or `run_cli`.

`agent run` starts a fresh process with a 900-second default deadline and a
maximum of 1800 seconds. It checks the exact source version and manifest
entrypoint, then leaves AWS authorization, lease, cost, and cleanup gates to the
workflow. A GUI process that already loaded an older bundle must restart before
using an updated module; in-process version mixing fails closed.

## Boundaries

- Public workflow and shell names are fixed. Private names must satisfy a
  bounded module grammar and be registered through the authenticated manifest.
- Every load verifies the AES-GCM artifact manifest, chunk hashes, artifact
  ID, logical path, and source SHA-256.
- This bundle contains implementation source only. The existing per-candidate
  approval, two-node cap, leased commands, timeouts, receipts, and cleanup
  remain inside the runtime controllers.
- JSON and JSONL receipt paths are virtual identifiers. Read and write them
  through `encrypted_json_store`; no plaintext receipt file is required.
- Do not put POC source in Git, plaintext command receipts, model event logs,
  or web queries. Candidate artifacts remain in their own encrypted namespace.
