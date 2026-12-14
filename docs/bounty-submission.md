# BountySubmission workspace

Daybreak's BountySubmission page shares one local backend with the command line.
SQLite is the authoritative store at `bounty-workspace.sqlite3`; LanceDB is a
rebuildable retrieval index at `bounty-memory.lancedb`. Both live under
`DAYBREAK_DATA_DIR` when it is set, otherwise under Daybreak's platform data
directory.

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

## CLI

```bash
./.venv/bin/python main.py --bounty status
./.venv/bin/python main.py --bounty add-engagement HackerOne Example --handle example
./.venv/bin/python main.py --bounty list engagements
./.venv/bin/python main.py --bounty search "scope reproduction evidence"
./.venv/bin/python main.py --bounty context-pack "report impact" --characters 6000
./.venv/bin/python main.py --bounty rebuild-memory
./.venv/bin/python main.py --bounty export-library daybreak-bounty-library.json
```

The GUI polls the store revision every 2.5 seconds, so CLI changes appear on the
BountySubmission page without restarting Daybreak.

LanceDB runs in a bounded helper process. If its native backend is unavailable
or exceeds the safety timeout, retrieval falls back to the SQLite lexical index
and transactional writes continue normally.
