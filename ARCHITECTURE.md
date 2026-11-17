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

## Advanced multi-agent evidence graph

The Edge Agent system is intentionally not a monolithic autonomous security model.

Discovery authority flows:

```text
repository evidence
 -> edge hypothesis
 -> routed specialist report
 -> independent falsification
 -> bounded reproduction contract
```

Remediation authority flows separately:

```text
confirmed/surviving case
 -> patch architecture
 -> generated diff
 -> independent adversarial diff review
 -> invariant-derived test plan
 -> temporary patched source digest
 -> gVisor validation receipts
 -> retest/repatch decision
```

Every transition is represented by a Pydantic handoff in `agent_models.py`. Fixed role prompts
live in `agent_prompts.py`; repository content is always passed as untrusted DATA. The graph
engine in `agent_graph.py` enforces three important program-level gates that model prose cannot
override:

1. a falsifier-rejected case cannot enter automatic remediation;
2. automatic remediation cannot begin before a safe reproduction contract exists;
3. a model cannot mark a patch remediated without at least one observed isolated post-patch
   validation receipt.

Automatic repatching is capped at three generations. Final source application additionally uses
a source-digest lease and atomic file replacement.

