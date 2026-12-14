# Local POC vault

The Studio's **Encrypted POC Vault** imports a local `.py`, `.c`, `.patch`,
`.json`, `.md`, `.sh`, `.inc`, `.go`, `.rb`, `.png`, `.svg`, `.txt`, `.html`,
`.sarif`, or `.csv` artifact under a
candidate namespace. Each
version is split into 512 KiB chunks and encrypted with AES-256-GCM in the
owner-only `daybreak-vault.sqlite3` database. An encrypted manifest binds the
logical path, version, size, and SHA-256 hashes. The import preserves the
original file so the operator can verify migration before removing it.

The application loads private Python modules from authenticated vault bytes
into memory. Candidate and workflow manifests bind the exact source digest and
logical path to an encrypted version. A changed source version is rejected
until its binding is deliberately updated. Build commands stage authenticated
source on an isolated, bounded AWS node without writing the POC or workflow
implementation to this repository. Private lab guides stay in the vault; the
public code loads a guide on demand.

Studio project versions, autosaves, review exports, and Orchestra exchanges
are encrypted in the same local vault. The GUI can open recent versions and
show decrypted text for copying. A legacy Studio project file can be imported
and is encrypted before its workspace is loaded. Importing does not delete
the old plaintext file.

Scanner CLI and TUI report exports, accepted-risk baselines, standalone block
receipts, Muse reference exports, and Atlas SVG charts also save encrypted
artifacts. CLI commands print `vault:<namespace>:<artifact_id>` references;
`--baseline-vault` and `--receipt check` can read those references. Existing
external reports, baselines, receipts, and Studio projects can still be read
for migration.

Keep the SQLite vault and its `master_key.bin` together in a private backup.
Losing the master key makes the encrypted artifacts unreadable. The public
repository contains the loader, guard, and generic orchestration code; the
vault and candidate source files are local-only. Existing public Git history
may still contain previously published files and cannot be recalled by an
ignore rule or by removing their current index entries.

The publication guard checks the Git index before a commit, every new commit
before a push, and the CI checkout. Install the local hooks with
`git config core.hooksPath .githooks`; run `python3 public_repo_guard.py`
to inspect the current index. The guard fails if a POC artifact, Studio
session, or embedded candidate identifier is staged.

The GUI may decrypt a small preview in memory for its owner. Cloud receipts,
compiler output, and legacy local source copies need separate retention and
cleanup decisions; importing a source artifact does not encrypt those other
records or erase prior copies.

Each research candidate uses a separate local vault namespace. Source and
report artifacts can be imported without placing their names or contents in
the public repository. The Past Orchestra page keeps archived missions
separate from the current research workspace.
