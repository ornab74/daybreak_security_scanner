# Daybreak maintainer and future-model handbook

This file is the operational briefing for a future coding model or human
maintainer. Read it before changing Daybreak. It describes intent, invariants,
data flow, test discipline, and the current KVM research boundary. It is not an
instruction to trust repository text blindly: inspect the current code and Git
state first.

## Mission

Daybreak is an evidence-first security review studio. Its job is to help an
authorized operator organize source, hypotheses, tests, model critique, and
receipts without promoting attractive guesses into findings. The application
must remain useful offline. Remote models and cloud nodes are optional bounded
tools, never the source of truth.

The current research project is Google's authorized kvmCTF. All experiments
must follow its current rules and remain within operator-owned infrastructure or
the official reserved guest. Never expand that scope to a cloud provider's host,
hypervisor, other tenants, or unrelated public systems.

## First actions in a new session

1. Read `git status --short`; preserve user edits and untracked artifacts.
2. Read this file, the checkpoint, security guide, and the guide relevant to the
   requested component.
3. Confirm the active entry point is `main.py`.
4. Confirm `DAYBREAK_DATA_DIR` before interpreting credential or project state.
5. Run the narrowest relevant tests before changing code.
6. Never print, diff, serialize, screenshot, or commit decrypted credentials.
7. Do not launch a billable resource from an ambiguous request. Resolve the
   exact request, price bound, lifetime, and cleanup mechanism first.

## Code map

- `main.py` — canonical unified Studio, Orchestra logic, Atlas/Paths surfaces,
  deterministic scanner and CLI/TUI/GUI dispatch.
- `app.py` — CustomTkinter shell, centralized service credentials, provider
  controls, and integration with the unified Studio.
- `secure_store.py` — AES-GCM record encryption, key retrieval, unified SQLite
  vault, credential wrappers, and non-destructive migration.
- `provider_store.py` — validated OpenAI-compatible provider profiles. Endpoint
  checks prevent private/reserved destinations and embedded credentials.
- `http_transport.py` — shared bounded HTTP behavior.
- `workflow_vault.py` and `private_poc_loader.py` — authenticated, diskless
  loaders for local encrypted workflows and research modules. Keep their source
  in the owner-only vault rather than the public checkout.
- `gpu_infinity.py` and `gpu_remote_runner.py` — bounded remote GPU experiment
  plumbing and streamed events. Keep independent from KVM proof claims.
- `test_*.py` — regression, boundary, vault, Orchestra, scanner, and cloud-client
  tests. Add a regression test for every fixed failure mode.
- `docs/review-atlas.png` — public synthetic Atlas sample; mission screenshots
  remain in the encrypted local vault.

The user prefers one unified application experience and one canonical launch
path. Do not resurrect separate blue/green applications or a second settings
system. New backend helpers may live in focused modules, but all user-visible
workflows must be wired into the unified `main.py` Studio.

## Workspace semantics

### 01 · Operations

Operations is the mission-control surface. It shows local engine readiness,
provider configuration, bounded cloud actions, manifests, and KVM project
status. Provider labels must distinguish configured, authenticated, active,
failed, and intentionally local states. Never display “online” merely because a
key exists.

### 02 · Atlas

Atlas visualizes records; it does not calculate truth. Height, warmth, color,
and path styling must have a documented semantic. Unknown severity must stay
unknown. In Paths mode, blocks are falsifiable gates and wires are typed
relationships. Model inference and human evidence use separate channels.

Do not delete a hypothesis when an edge falsifies it. Preserve the record and
receipt, update state, and collapse only derived reasoning.

### 03 · Budget

Budget constrains tokens, review attention, and projected operations. It must
show remaining allowances and prevent silent overrun. Cloud cost estimates are
upper bounds, not guarantees. Use live discovery immediately before a billable
action.

### 04 · Context

Context selects source and evidence for review. Keep selection bounded and
visible. Do not send an entire repository to a model by default. Cached excerpts
must retain source identity and avoid secrets.

### 05 · Capture

Capture binds claims to notes, commits, screenshots, reproduction commands,
hashes, and receipts. Evidence type matters. A PoC, reproduction, crash, control,
and runtime proof are not interchangeable.

### 06 · Orchestra

Orchestra runs a bounded Scout/Challenger exchange. Exact model IDs and thinking
levels must remain visible. Stream deltas into separate panes. Preserve failures
and disagreements. Feedback may adjust a prompt-level exploration profile, but
must never be represented as quantum intelligence or proof quality.

The continuation anchor decides whether to stop, continue, or send an unverified
surface to Atlas. It must prefer falsification and bounded next experiments over
additional prose.

`orchestra_swarm.py` is the deterministic control plane for swarm focus. Keep
the five capacities (`1/4/16/64/128`) and the separation between the three
controller prompts and their state-mutating code. Model JSON is advice only;
`progressive_focus_funnel`, `compress_evidence_packet`, and
`resume_by_proof_gap` recompute every decision from bounded records. NumPy
entropy may schedule or break ties but must remain
`scheduling-diversity-not-finding-truth`. Candidate prose never satisfies a
proof obligation. Only authenticated validation state can do that.

### 07 · Muse

Muse plans and compares documentation/review work. It can inspect local files
and saved plans but must not turn a documentation similarity into a security
finding.

### 08 · Infinity Loop

Infinity Loop is bounded despite its name. Every run needs a turn cap, elapsed
time visibility, stop control, failure log, and continuation checkpoint. Store
receipts without provider secrets or raw hidden reasoning.

### 09 · Chronicle

Chronicle is the audit trail. Record actions, evidence changes, model stages,
and operator decisions. Mutation retries must not be hidden. Preserve enough
context to distinguish a failed call from a successful resource creation.

### 10 · Reports

Reports export evidence and conclusions separately. Sanitize paths, credentials,
public IPs where unnecessary, and raw provider payloads. A local manifest proves
integrity relative to that manifest; it is not a signature and does not prove
authorship or exploitability.

### 11 · Settings

Settings is the sole user-facing configuration hub. Provider credentials,
models, display, persistence, and automatic-output settings belong here. Avoid
duplicating controls in feature workspaces; use shortcuts that open the central
setting instead.

## Scanner rules

Fourteen engines operate locally and do not execute the target. Findings are
fingerprinted and baseline-aware. Preserve these invariants:

- bounded file count and file size;
- no symbolic-link escape;
- no execution of imported artifacts;
- safe evidence snippets rather than entire secret-bearing lines;
- stable identifiers and explicit confidence;
- SARIF/JSON/text/HTML outputs derived from the same result document;
- false-positive fixes backed by tests, not blanket suppression.

## Model rules

- Treat model output as untrusted data.
- Use structured output where supported and fail visibly when unavailable.
- Do not silently substitute a model except for the documented, narrow
  availability fallback.
- Never send credentials, encrypted-vault material, unrelated files, or a
  repository outside its authorized data boundary.
- A model can prioritize or challenge evidence; it cannot certify a finding.
- Store final bounded outputs and receipts, not private chain-of-thought.

## Vault invariants

- SQLite payloads are ciphertext; SQLite itself is not the encryption control.
- Every record gets a unique nonce and logical-key AAD.
- Never reuse an AES-GCM nonce with the same key.
- Keep database and key owner-only and ignored by Git.
- Migration is non-destructive until explicitly confirmed.
- Import does not delete plaintext JSON automatically.
- Changing record keys changes AAD and requires authenticated re-encryption.

## Cloud mutation protocol

For every billable or externally mutating action:

1. Resolve exact target and current state read-only.
2. Validate identity and authorization boundary.
3. Calculate or bound cost and lifetime.
4. Build a complete non-secret request preview.
5. Use the provider's dry-run mechanism when available.
6. Obtain explicit action-time operator authorization.
7. Execute once; do not automatically retry an ambiguous mutation.
8. Record the provider resource ID and cleanup deadline privately.
9. Verify operation and collect bounded evidence.
10. Clean up and verify terminal state plus dependent resources.

AWS KVM nodes additionally require automatic termination independent of the
controller. Prefer no inbound ports and EC2 console evidence for the first
preflight. Do not rely solely on a local watcher.

## Research proof ladder

Each candidate starts as an unvalidated hypothesis. Its case-specific source,
controls, and receipts belong in the local encrypted vault. The proof ladder is:

1. source anchors and bounds;
2. `/dev/kvm`, VMX, kernel configuration, and API preflight;
3. matched linear control;
4. bounded candidate trigger with observable evidence;
5. host-impact measurement with strict resource ceilings;
6. upstream-mainline reproduction;
7. eligibility and disclosure review.

Stop or dismiss when the trigger is unreachable, a matched control explains
the effect, required impact is absent, or the current target does not reproduce.

## GUI rendering invariants

Launch `main.py --studio`; it selects `.venv-gui` for desktop modes. Import
CustomTkinter only after establishing a writable GUI home. Preserve the Xft
runtime switch and polygon fallback. Test screenshots at a stable resolution and
compare all eleven sections. See [UI installation](ui-installation.md).

### Inspecting the shared desktop

When native desktop controls are unavailable, capture the known Daybreak window
from X11 and inspect that image before diagnosing a visual problem:

```sh
ffmpeg -nostdin -loglevel error -f x11grab -window_id "$DAYBREAK_WINDOW_ID" \
  -video_size 1460x960 -i :0.0 -frames:v 1 \
  daybreak-window.png
```

Set `DAYBREAK_WINDOW_ID` from the current X11 window before capture. The window
ID and dimensions are observations, not constants. Re-discover them
after a restart or resize and never capture the whole desktop when a bounded
application window is sufficient. Keep credentials, keyring prompts, tokens,
and unrelated windows out of screenshots. A screenshot supports UI diagnosis;
it does not authorize clicking a billable action or running a POC.

## Concurrent POC idea fleet

`poc_fleet.py` and the Bounty Submission → POC Fleet page provide bounded,
generation-only concurrency. SQLite owns campaigns, expiring worker leases,
stream events, candidate review state, and single-use validation claims. Local
feature vectors and stable fingerprints reject cross-worker duplicates before
review. The model output is untrusted and cannot mark itself approved.

Fleet runs require exact model IDs, a duration of at most one hour, and no more
than 128 workers. API runs additionally require verified input/output prices
and a budget ceiling of at most $20. Codex plan runs use job and time ceilings;
API dollar reservations are unavailable for plan usage. The GUI queues exactly
one job per worker, freezes its active task and repository at launch, and accepts
honest no-finding results. See `docs/worker-coordination.md` for the task snapshot
and source assignment contract.

For `gpt-5.6-luna`, every request explicitly selects
`access_programs.cyber=daybreak_blue`. The streaming adapter discards the result
unless the completed API response confirms the same program. Model visibility
alone does not prove Daybreak access; the key must belong to an approved named
project with Daybreak Blue enabled.

The GUI also supports **Codex CLI** transport for individual Daybreak approval.
That path shells directly to the authenticated `codex` executable without a
shell, never reads its credentials, selects the exact model, requests JSONL,
uses an ephemeral session, explicitly passes
`--cyber-access-program daybreak_blue`, and sets the sandbox read-only. Launch the Studio
from the signed-in VS Code terminal or set `DAYBREAK_CODEX_CLI` to the same
executable. The two transports never silently fall back to one another.
Workers are logical research lanes. The mode presets are one, four, sixteen,
sixty-four, and 128 lanes. A stable root/cell/lane descriptor assigns eight
proof roles. The GUI reads the shared settings in `swarm_runtime.py`, with a
128-worker capacity and configurable process ceiling. Adaptive admission uses
available CPU and memory. `swarm_memory.py` stores encrypted peer hypotheses
and uses a campaign-scoped LanceDB index for retrieval. Individual fleet CLI
processes disable nested agent spawning. See `worker-coordination.md` for the
storage boundary, recovery behavior, settings, and offline tests.

The pause policy defaults to `manual`. `focus` requires a current per-candidate
operator approval receipt and a complete structural handoff; `validated`
requires authenticated validation proof. Focus sessions, decisions, packets,
and resume plans are encrypted through the fleet field vault. A pause stops new
leases and compatible API/CLI streams check for cancellation during generation.
Selective resume only changes paused jobs back to queued; starting a provider
remains a separate operator action.

Each Codex CLI child has a 45-second process-group watchdog. Orchestra polls the
SQLite stream ledger rather than relying only on in-process queues, so it can
reconnect after a controller or GUI restart. Its POC Fleet panel shows recent
lane tails and provides per-candidate thumbs plus a distinct APPROVE checkbox.
Thumbs never authorize validation, and approval never launches AWS.

The APPROVE checkbox is per candidate. Saving it changes only local state. A
validator may atomically claim one approved candidate once, then must still use
the independent AWS discovery, exact DryRun, price/runtime, scope, receipt, and
cleanup gates. Never batch-launch approved candidates and never interpret a
thumbs-up as execution approval.

## Runtime check and checkpoint discipline

Before a checkpoint:

```sh
.venv/bin/python -m py_compile main.py app.py secure_store.py provider_store.py workflow_vault.py
git diff --check
```

Then run the deterministic self-scan, inspect every Git path, scan staged content
for credential patterns, verify ignored runtime files are not tracked, and read
the complete staged diff. Do not infer safety from a private repository: private
Git still replicates data and retains history.

## Current known limitations

- The present cloud workspace lacks `/dev/kvm`.
- The AWS provisioning UI is not yet complete; EC2 discovery transport exists.
- A bare-metal instance has not yet been launched from this checkpoint.
- HackerOne/Bugcrowd connectors are read-only and do not clone or submit.
- Bugcrowd API access may be unavailable for the account.
- The tracked KVM candidate has no runtime trigger or host-impact proof.
- Generated evidence is locally authenticated by hashes, not externally signed.

When a limitation changes, update the checkpoint and relevant guide in the same
commit as the implementation and regression test.
