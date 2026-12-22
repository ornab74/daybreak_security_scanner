# BountySubmission workspace

Daybreak's BountySubmission page shares one local backend with the command line.
The relational index is `bounty-workspace.sqlite3`; report, scope, and memory
text is stored as authenticated AES-GCM rows in `daybreak-vault.sqlite3`.
Both files live under `DAYBREAK_DATA_DIR` when it is set, otherwise under
Daybreak's platform data directory. Search ranks decrypted cards in process
memory and does not write a plaintext index.

The workspace includes:

- HackerOne and Bugcrowd read-only synchronization using Daybreak's encrypted
  credentials;
- engagement and explicit in-scope/out-of-scope asset ledgers;
- planned/completed run surfaces and receipt paths;
- a report builder and local report library with Markdown and Atlas bridges;
- bounded context packs and deterministic chromographic retrieval views;
- an integration catalog whose modes distinguish implemented live reads from
  extension-ready adapters.

No code path submits or mutates a platform report. Drafts require human review
and explicit submission on the relevant program platform.

Repository engagement intake accepts HTTPS repositories on GitHub.com and
GitLab.com, including GitLab subgroup paths. Linked repositories are research
artifacts; intake keeps scope verification pending and bounty eligibility unknown.

## CLI

```bash
./.venv/bin/python main.py --bounty status
./.venv/bin/python main.py --bounty add-engagement HackerOne Example --handle example
./.venv/bin/python main.py --bounty list engagements
./.venv/bin/python main.py --bounty search "scope reproduction evidence"
./.venv/bin/python main.py --bounty context-pack "report impact" --characters 6000
./.venv/bin/python main.py --bounty rebuild-memory
./.venv/bin/python main.py --bounty export-library
```

The GUI polls the store revision every 2.5 seconds, so CLI changes appear on the
BountySubmission page without restarting Daybreak.
Refreshes preserve the selected engagement, its scope filter, and selected
reports and runs. Fleet checkbox changes remain pending across refreshes and
pages until **Apply checkbox reviews** is selected; browsing or voting does not
apply those changes.

Offline GUI regression checks use synthetic data and never start a model or
target test. With the project environment activated, an isolated
`DAYBREAK_DATA_DIR`, and a working display, run:

```bash
python -m unittest -v gui_regression
```

`export-library` returns a `vault:bounty-reports:<artifact_id>` reference.
Report drafts and Atlas bridges also remain in the local encrypted vault until
explicitly opened in the GUI. The `rebuild-memory` command confirms the number
of available cards; no on-disk memory index is created.
