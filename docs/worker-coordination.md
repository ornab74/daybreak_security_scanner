# Hierarchical workers and shared retrieval

The local scanner supports 128 logical workers arranged in eight cells of
sixteen. Each lane has a reviewer role and proof requirements. The existing
focus controller can pause broad exploration, compress a handoff, and resume
selected lanes for an unresolved proof requirement. Model agreement remains
unverified until independently supported by evidence.

## Shared memory

Accepted hypotheses are published to a campaign-specific memory store. Their
text, cell, role, and status are AES-GCM encrypted in the local SecureVault.
LanceDB holds opaque identifiers and keyed 192-dimensional vectors. It contains
no plaintext hypotheses or role metadata. Vectors expose similarity structure
and are not themselves encrypted. The local master key remains on this computer.

Each subsequent worker retrieves up to four relevant peer records. Retrieval
prefers other cells and distinct roles to reduce repeated work and feedback
loops. Retrieved records are labelled untrusted reference data. They cannot
change review status, authorize actions, or satisfy proof requirements.

One controller serializes index writes for each campaign. Encrypted records
are authoritative. Opening a campaign reconstructs its LanceDB index, including
records left by an interrupted write. Index publication errors are counted in
the run result. Retrieval failures stop new admission and report an error.
Campaign indexes and retrieval are isolated from other campaigns.

## Settings and admission

Settings → Worker coordination and shared memory stores the worker capacity,
concurrent process ceiling, adaptive admission preference, and memory preference
in the existing application settings database. The POC Fleet page reads the
saved capacity and chooses the matching mode. Defaults are 128 workers and a
128-process ceiling with adaptive admission enabled.

Adaptive admission reserves one GiB of available memory and estimates 512 MiB
per process. It also limits concurrency to twice the available CPU count,
including cgroup CPU quota. These are scheduling estimates. They do not
guarantee a process memory bound. The admitted count is displayed in Settings
and recorded in run results. Disabling adaptation permits the selected process
ceiling and can exhaust machine resources at high concurrency.

The GUI's fleet workers are separate CLI processes controlled by the
application. Each fleet process disables nested agent spawning so the 128-worker
fleet does not recursively multiply. The application uses its saved admission
ceiling independently of Codex's per-session limit.

Provider cooldown, stop, and review controls remain in effect. Saving settings
never starts a run. API transport requires verified input/output prices and a
dollar reservation before each request. Codex CLI transport uses the signed-in
ChatGPT plan; API dollar estimates do not describe that plan's usage. The GUI
queues exactly one job per logical worker and applies a time ceiling of at most
one hour. The default is 30 minutes. API cost is displayed as unavailable for
plan runs, rather than presenting an invented dollar price.

## Task-specific prompts

The fleet reads the selected engagement and the Studio's active objective,
shows the resulting objective alongside a local repository selector, and saves
these values in the campaign configuration at launch. Subsequent GUI changes
do not change that configuration. Repository assignments derive from tracked
source paths in the selected checkout; no product-specific directory map or
KVM guide is injected into a repository task. Source path assignments and the
repository revision are captured before workers start.

Source review requires the CLI transport, a clean tracked checkout, and the
captured commit. Up to sixteen relative source scopes limit the inventory.
Balanced deterministic assignments retain every eligible file in an encrypted
manifest; a pass seed rotates group order and file chunks. Prompt size limits
report the number of unshown hints instead of silently dropping assignments.
The inventory excludes common dependency, documentation and test directories,
unsupported extensions, and source files larger than 1 MiB.

Revision and tracked cleanliness checks run before and after each provider
request. Detected drift stops new admission and holds affected results as
inconclusive. These checks do not freeze the filesystem, inspect untracked
files, or detect a modification reverted between checks.

Encrypted per-job receipts separate model-reported file paths from paths
observed in successful, conservatively parsed simple read commands. The latter
are command observations, not proof that all bytes were read or understood.
Shell pipelines and ambiguous commands are deliberately not counted. Receipts
also retain bounded summaries, unresolved questions, source revision and token
usage. The GUI's **Review receipts** opens the local records. Source command
output is not copied into these receipts. Negative results enter the same
campaign-scoped untrusted peer memory as candidate hypotheses.

**Gaps / next pass** compares eligible paths against model reports and command
observations separately, groups missing provenance by directory, and displays
bounded unresolved questions. Choose a directory with missing model path
reports and press **Prepare selected directory** to set its source focus,
increment the pass seed, and build a fresh High/Critical review objective with
up to sixteen path hints. This action does not launch a provider. Preparation
requires the same target repository and clean captured revision; it rejects
directories without missing model reports. The normal Run action starts the
bounded campaign. A missing path record is not evidence that a file was unread
or that the source has a security defect. Questions remain untrusted display
data; they are not copied into executable actions or model instructions.

Observation parsing accepts one simple read after an exact target-directory
change, including a relative `cd .`. It rejects other compound commands,
expansions, help/version invocations and shell comments used as apparent paths.
Ambiguous commands stay uncounted; these counts still do not establish complete
reads or semantic coverage.

Workers may report `no_finding`. That result completes a job without creating a
candidate. Claimed repository candidates must name an existing in-repository
source line, provide evidence, and claim High/Critical severity. They remain
unverified and require independent validation and duplicate review. Job leases
outlast the campaign to prevent a slower worker from being assigned twice.
Workers may also report `inconclusive`; a purported negative result without any
reported or observed file path is held in this state automatically.

The fleet page displays persisted finished, active, queued, no-finding, candidate,
and failure counts. Reopening the page reconnects to an active campaign or shows
the latest saved counts. Stop requests cancel active providers through the
existing stop control. Starting another campaign while one is running is rejected
inside a database transaction.

## Verification

Run `.venv-gui/bin/python -m unittest -v swarm_coordination_regression` with the
normal `DAYBREAK_DATA_DIR` set. These tests use synthetic records and an offline
provider. They exercise 128 publications through a 16-thread pool,
retrieval diversity, campaign isolation, index reconstruction, absence of
plaintext in stored files, process admission, and the fleet integration.

The suite also runs 77 synthetic jobs with 77 logical workers and four concurrent
workers. It checks one recoverable provider failure, 75 duplicate records, and
stable branch identities across 400 jobs. This is an offline coordination check,
not 77 model agents or a vulnerability assessment. A recoverable worker error
keeps Run disabled until the campaign's terminal event arrives. The process
limit shown at launch is the limit passed to the runner.
Additional regressions cover balanced 77-way assignments, path scope escapes,
source drift, receipt encryption, reported versus observed paths, missing review
evidence, negative peer memory, and concurrent draining of verbose CLI stderr.
Completed job queues report `jobs exhausted`; a rejected cost reservation reports
`budget ceiling`, including when the budget prevents the first request.

LanceDB initialization can stall in a restricted sandbox on the managed desktop.
Run these checks in the desktop runtime when that happens; do not interpret a
stalled database open as a completed test.

The running GUI must load the changed Python modules before these controls
appear. Existing windows keep the code loaded at their launch.
