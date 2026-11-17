# Agent separation and trust model

The design intentionally avoids a single all-powerful prompt.

- **Triage Router** has minimal authority and cannot claim source vulnerabilities from manifest metadata.
- **Line Highlighting Agent** can assert findings only from a bounded exact source snapshot and must return exact spans.
- **Security Diff Agent** can propose text but has no write capability.
- **Diff Verifier** is prompted independently and treats the proposed patch as hostile data.
- **Local validators** sit between model stages, so model-to-model agreement is not sufficient on its own.

This makes the pipeline closer to a sequence of independently constrained security principals than a chain of free-form agents.

## Chromatic Security Lab and isolated validation principal

The passive scanner and the PoC validation plane are separate security principals.

- **Passive scanner** may inspect bounded source and metadata, but never executes target code.
- **Security surface compiler** converts findings into deterministic L0-L3 chromatic coordinates.
  Coordinates are retrieval/grouping hints and never establish exploitability.
- **PoC job planner** binds one explicit finding fingerprint, one canonical source digest, one
  immutable image digest, one argv vector, and one bounded sandbox policy.
- **Security invariant compiler** makes isolation obligations inspectable before and after
  execution: `runsc`, no network, least privilege, non-root, read-only source/root, resource
  ceilings, source integrity, and finding binding.
- **gVisor validator** is the only execution principal. The local/remote implementation inserts
  no shell and requires an administrator-preloaded image (`--pull=never`).
- **Remote transport** uses a distinct runner key, strict host-key validation, no forwarding,
  and a root-owned forced command. The runner account is not a Docker-group member.
- **Evidence store** is rebuildable. It indexes chromatic coordinates and validation receipts,
  but never becomes the authority for repository source or authorization.

Authority order is deliberately one-way:

1. current source/repository state and explicit authorization;
2. deterministic scanner/source evidence;
3. observed isolated validation receipts + invariant proof;
4. chromatic/historical similarity.

A lower layer may prioritize inspection or suggest a validation strategy; it cannot override a
higher layer. A sandbox outcome of `reproduced` means only that the explicit reproduction
contract behaved as expected against the exact source digest.

