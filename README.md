# Daybreak Super Scanner

Daybreak combines deterministic source scanning, a local evidence-review desktop,
and optional model-assisted research. Its agent fleet creates prompts from the
active GUI task and selected repository, records honest negative results, and
keeps unverified candidates separate from validated findings.

[Agent fleet](#task-aware-agent-fleet) · [Technical paper and equations](#technical-paper) · [Experimental ideas](EXPERIMENTS.md)

## Documentation

- [Future-model and maintainer handbook](docs/AI-MAINTAINER-GUIDE.md)
- [Operator guide](docs/operator-guide.md)
- [Credential setup](docs/credential-setup.md)
- [Native UI installation and rendering recovery](docs/ui-installation.md)
- [Security and encrypted storage](docs/security-and-storage.md)
- [Provider and program integrations](docs/integrations.md)
- [BountySubmission workspace and shared CLI](docs/bounty-submission.md)
- [Worker coordination, shared memory, and task snapshots](docs/worker-coordination.md)

## Native Review Studio

Explore an existing report, review the evidence behind each decision, and
save your place across sessions. Review Studio is a local Python desktop
application; offline review does not require a provider API key.

![Gradient Atlas sample of 480 records across 80 files. File averages are 54.0% read, 49.6% closed and 60.3% documented.](docs/review-atlas.png)

*Gradient Atlas · Synthetic review data* · [Full-size PNG](docs/review-atlas.png) · [Vector SVG](docs/review-atlas.svg)

**Try the interactive demo** after installing the project dependencies, with Tk
and a desktop display available.

```bash
python3 main.py --studio --atlas-demo
```

[Read the chart](#gradient-atlas) · [Open your own report](#start-here) · [Resume a long review](#infinity-loop) · [Export a chart](#export-a-chart)

### Start here

```bash
python3 main.py --studio
python3 main.py --studio existing-report.json
```

The first command opens a small sample. The second imports your report.
The thirteen unified views are coordinated by [main.py](main.py) and its helper
modules. Install [requirements.txt](requirements.txt), including the encryption
and desktop dependencies. Operations embeds the CustomTkinter workbench in the
same Studio window.

Opening a saved assessment and estimating GPU requirements are local operations.
Explicitly starting a model-assisted workflow can transmit selected task context
and source through its configured provider. A source review does not execute a
PoC or establish exploitability.

### Unified interface

The unified desktop has thirteen numbered sections. Mission screenshots are
private artifacts in the encrypted local vault. This public sample shows only
synthetic review data:

[![Synthetic Review Atlas sample](docs/review-atlas.png)](docs/review-atlas.png)

1. **Try the sample.** Rotate the terrain, switch to Coverage, and press Play.
   The two states in the sample are synthetic. Opening your own report replaces
   the sample.
2. **Bring in a report.** Choose **Import report** for Daybreak JSON, a Codex
   findings export, SARIF 2.1.0, or a text or Markdown review. Use **Open** for a
   saved Studio project. The workspace accepts up to 5,000 records and 10 MiB
   per input report.
3. **Pick a block.** The inspector shows the current record, owner, linked
   evidence, assessment count and allowance. Open Context for other records in
   that file. The file index reaches obscured blocks and other groups of 500.
4. **Make a decision.** Use **Context → Edit review**, then **Capture** to link
   evidence. Resolve or accept the record with a written decision. Review the
   summary before approving a local handoff under **Reports**.
5. **Save the project.** Choose a passphrase for an encrypted copy. Keep original
   artifacts and a trusted copy of their receipts separately. A milestone is
   retained inside a project, so save the project to keep it across sessions.

### How the workspaces connect

| Workspace | Main control | What changes |
| --- | --- | --- |
| **Operations** | Scanners, manifests, KVMCTF Lab and provider shortcuts | Run bounded analysis and open shared configuration |
| **BountySubmission** | Engagements, scope, runs, drafts and POC Fleet | Select an active research task and run bounded agent jobs |
| **Atlas** | Rotate, zoom, click, Shift-drag | Select a file, pin a group or paint a budget |
| **Budget** | File slider and operation plan | Change allowances, record usage and estimate costs |
| **Context** | Folder tree and section minimap | Annotate, cite, cache an excerpt or document a decision |
| **Capture** | Evidence graph and radar | Link notes, commits, screenshots and test receipts |
| **Orchestra** | Review columns and memory plan | Compare saved assessments and plan sequential jobs |
| **Past Orchestra** | Saved mission configuration and aggregate receipts | Inspect earlier exchanges without treating them as proof |
| **Muse** | Profile comparison, local file checks and receipts | Compare saved documentation plans and pinned files |
| **Infinity Loop** | Reading list, timer and four trend charts | Resume reading and track changes to saved documentation |
| **Chronicle** | Milestone slider and review comparison | Compare, replay or restore a checkpoint |
| **Reports** | Export cards and approval control | Write a local report, evidence index or approved handoff |
| **Settings** | Services, models, credentials, display and automatic outputs | Configure providers and change workspace persistence and appearance |

### Live inter-model Orchestra

Section **07 · Orchestra** accepts exact custom OpenAI model IDs and an
independent thinking level for each seat. Its bounded exchange is:

1. **Scout draft** — source-grounded hypotheses and falsification checks.
2. **Challenger review** — rejection of unsupported claims and ranked validation.
3. **Scout revision** — disagreements preserved in a conservative validation matrix.

The default KVMCTF pairing is `gpt-6.3-astra` at medium thinking with
`gpt-5.6-sol` at medium thinking. Daybreak never silently substitutes another
model. Separate Scout and Challenger panes display text deltas plus lifecycle
events, elapsed time and delta counts. Each seat has visible thumbs feedback;
feedback chosen during a run is attached to the final stage receipt.

Choose a 3, 5, 7 or 9 turn budget. Longer runs pause at odd-turn checkpoints
for an explicit continuation decision. **Stop · Send to Atlas** creates an
unverified scan-surface record with evidence hashes and a next check rather
than promoting a model claim. A three-wire PennyLane RGB controller maps recent
feedback into a visible prompt-level exploration profile. It never represents
quantum intelligence and never sends an unsupported API `temperature` to a
reasoning model. Metadata-only stream events are logged privately under the
Daybreak data directory.

The gradient surface measures structural use of evidence, uncertainty, next
checks, and challenge language; it is explicitly not a truth or severity
score. Exchange JSON includes per-stage hashes and always remains
`submission_ready: false` until independent runtime evidence exists.

Orchestra also exposes a deterministic swarm conductor with `SINGLE_1`,
`CELL_4`, `FOCUSED_16`, `DEEP_64`, and `FULL_128` modes. At the larger modes,
workers are arranged as eight stable cells of sixteen lanes; the root conductor
is code, not another model conversation. Three controller contracts implement a
progressive focus funnel, evidence set-cover compression, and selective resume
by one proof gap. A configured `focus` or `validated` gate can stop admission,
cancel compatible in-flight streams, checkpoint the remaining lanes, and hand a
bounded packet to one Scout. Resumption requeues only exact checkpoint IDs and
never starts a provider by itself.

The existing NumPy locality surface supplies duplicate repulsion,
contradiction charge, and cross-locality diversity only for scheduling and tie
breaking. PennyLane RGB remains prompt feedback only. Neither surface changes a
proof obligation, validates a candidate, authorizes a run, or becomes finding
evidence. Focus and resume receipts bind the deterministic decision, evidence
packet, prompt-contract hashes, token reserve, and encrypted SQLite state.

### Gradient Atlas

The [sample chart](docs/review-atlas.png) groups files by two percentages.
Read across for the share of records closed and up for the share of
documentation checks met. Each number in the grid counts files.

For example, the **4** in the rightmost column at **80% evidence** represents
four files in the 100% coverage and 80% evidence group. Their records are
closed, but some documentation checks are still open. The chart rounds both
axes to the nearest ten percentage points.

In the [interactive demo](#native-review-studio), select a point near the
right edge of **Combined** and open **Context** to inspect the records behind
it. Block height shows reading progress. Use the timeline to compare the two
saved milestones, or open **Infinity Loop** to explore 12 review checkpoints.
You can reopen the demo from **Settings → Open Atlas demo**.

| Control | How to read it |
| --- | --- |
| **Combined** | Horizontal position represents closure. Vertical position represents evidence completeness. The two values determine each tile’s color together. Default metric height follows closure. |
| **Reading** | Each finished record counts as one. A record with three of four sections read counts as 0.75. The file shows the average of its records. |
| **Palette** | Studio uses distinct ramps by metric. Sunset applies a warm ramp. Contrast increases brightness across the range. The numeric labels remain available for every palette. |
| **Height** | Choose the selected metric, recorded file size, a separate numeric layer, or Flat for equal base heights. |
| **Midpoint** | Move the middle shade to a percentage between 1 and 99. For example, 25 gives more color variation to the first quarter of the scale. The underlying values stay fixed. |
| **Distribution** | The legend covers all files, including those outside the visible terrain. Click to select the nearest point, then click again to cycle through files grouped at that point. |

Numeric colors use OKLab interpolation. On Combined, the four corners of
the Studio palette are indigo for low values on both axes, green for high
closure, violet for high documentation, and pale cyan for high values on
both. **Evidence** gives equal weight to provenance, summary, owner,
a recorded closure decision and a test receipt. A complete checklist
does not establish that a reported issue is valid or that a test passed.

Rotate or zoom and switch layers to keep the same camera. Scrub the timeline
to compare full milestones on the same layer. Terrain and index values come
from the selected milestone. The header and current record continue to show
the live workspace. Older count-only milestones support limited playback.

#### Export a chart

Choose **Reports → Atlas chart** for the current project. The SVG contains
aggregate counts and equally weighted file averages. It omits paths, review
notes and record IDs and has no scripts or external loads.

These commands work without a graphical display when Python has Tk installed.
The SVG label becomes an encrypted vault artifact and the command prints its
`vault:studio-exports:<id>` reference. Without an input, the first command uses
the same synthetic data as the [sample SVG](docs/review-atlas.svg). For saved
projects, open the encrypted workspace in Studio and use Reports.

```bash
python3 main.py --studio --atlas-svg example.svg
python3 main.py --studio --atlas-svg report.svg existing-report.json
python3 main.py --studio --atlas-svg current.svg --project saved.studio.json
```

### Reading the terrain

Each block represents a file mentioned in the report. Blocks sharing a directory
sit together. Footprint is decorative. Height follows the chosen metric unless
**Use recorded file size for height** is selected. That option uses the square
root of relative file size. A missing size gets minimum height. Report paths
are labels and are never opened to infer sizes.

**Decisions** combines the following states. The first applicable rule wins.

| Color | Meaning |
| --- | --- |
| 🟪 Violet | Contradictory decision labels or divergent reviews |
| 🟩 Emerald | Every record for the file is resolved |
| 🟦 Cyan | All records are closed, including accepted decisions |
| 🟥 Crimson | A reported critical item is present in a file still under review |
| ⬜ Silver | Reported severity is unknown |
| 🟨 Amber | No supporting items are linked |
| 🟧 Orange | Documentation or remediation is pending |

The independent **Severity** layer shows the highest supplied severity for a file,
including closed records. Prefer Daybreak JSON for exact levels. Where SARIF
provides only a level, error maps to High, warning to Medium, and note or none to
Info. The original level remains in the record. **Coverage** counts resolved and
accepted records. **Evidence** measures documentation completeness. **Ownership**
uses stable colors for owner labels. **Usage** and **Repetition** use recorded
tokens. No layer predicts undiscovered issues.

### Feature checklist

Checked items describe behavior provided by this build. Open items identify
limits or missing live integrations. The checklist records implementation
status, not a certification of every display configuration.

#### 1–6 · Visual review

- [x] **01 · Severity surface.** Graded tile heights and shaded faces display existing labels.
- [x] **02 · Coverage heatmap.** File closure ratios distinguish partial from completed review.
- [x] **03 · Repository terrain.** Group by folder, rotate, zoom and switch to supplied file sizes.
- [x] **04 · Evidence overlay.** Compare documentation quality and inspect linked item counts.
- [x] **05 · Uncertainty shading.** Enable subdued colors and hatching for disputed, unknown or unsupported entries.
- [x] **06 · Revision playback.** Compare compatible saved reports and animate severity or closure over labeled milestones. No Git history is fetched.

#### 7–12 · Token planning

- [x] **07 · File wallets.** One allowance per file across all associated records.
- [x] **08 · Token painting.** Click a block or Shift-drag a region to apply a limit. Escape ends paint mode.
- [x] **09 · Budget redistribution.** Release unused tokens on closure and balance available funds among open files.
- [x] **10 · Reusable briefs.** Save deterministic text excerpts with section citations and content hashes.
- [x] **11 · Usage heatmaps.** Inspect logged allowance use and repeated-input ratios. Input and output are recorded separately.
- [x] **12 · Cost simulator.** Estimate token cost, GPU time and hourly rental cost from editable rates.

| Operation | Initial allocation |
| --- | ---: |
| Project documentation | 20,000 |
| Existing evidence organization | 25,000 |
| File review summaries | 40,000 |
| Remediation explanations | 35,000 |
| Independent patch review | 30,000 |
| Final report | 15,000 |
| Emergency reserve | 15,000 |
| **Total** | **180,000** |

The operation plan and file wallets describe the same pool. The simulator
excludes the reserve. Estimated seconds equal active tokens divided by the
entered throughput. Combined cost includes the blended price per million tokens
and estimated GPU hours times the entered hourly rate. Use a zero rate for any
cost that does not apply. File limits cannot fall below logged usage. A region
that would exceed the pool is rejected as a unit. These are local planning limits,
with no outside billing enforcement.

#### 13–18 · Context and navigation

- [x] **13 · Document sections.** Prefer headings, paragraphs and sentences, with a bounded fallback for long uninterrupted text.
- [x] **14 · Nested explorer.** Traverse folders, files, records, notes, bookmarks and evidence.
- [x] **15 · Section passport.** Inspect the project citation, format version, SHA-256 digest, history and token charges.
- [x] **16 · Context minimap.** Click or drag to jump through annotated report sections.
- [x] **17 · Content cache.** Reuse saved briefs for unchanged text in a project, including after reopening.
- [x] **18 · Cross-references.** Copy a citation such as `DB-0001·01` into a note and follow it within that project.

#### 19–24 · Evidence and history

- [x] **19 · Capture cards.** Pin and reuse comments, existing test outputs, screenshot receipts and change references. File contents are excluded.
- [x] **20 · Evidence graph.** Follow the selected record’s links to supporting cards.
- [x] **21 · Activity replay.** Scrub events for saved decisions, reviews and evidence changes. The log retains the latest 1,500 actions.
- [x] **22 · Freeze frames.** Store digest-checked state under a revision label and take a recovery checkpoint before restoring. These are application-level snapshots. Store trusted copies separately for tamper resistance.
- [x] **23 · Disagreement checks.** Compare structured review verdicts, imported statuses, decision labels and closure status. Free-form text is not interpreted automatically.
- [x] **24 · Completeness radar.** Track provenance, summary, owner, decision and hashed test evidence as five equal checks.

#### 25–30 · Models and cloud operations

- [ ] **25 · Hosted Muse Glimmer librarian.** Local glossary, cached excerpts and approved handoffs work offline. No DigitalOcean service is provisioned.
- [x] **26 · Model parliament.** Compare dated work through independent Local Codex, Muse Glimmer and OpenAI note columns. Import text or paste it, assign verdicts and approve individual exports.
- [ ] **27 · Live VRAM scheduler.** The local planner estimates fit, memory reserve, job duration and cooldown. Reordering and pause affect the plan only. There is no hardware telemetry or inference control.
- [x] **28 · Local Codex continuity.** Import saved findings and notes, review decisions and export approved documentation without a Daybreak API. No account access is required.
- [ ] **29 · Managed cloud regression environments.** A portable test capsule runs built-in Studio checks in a temporary working directory on the current machine. It does not provision an isolated cloud machine.
- [x] **30 · Automatic local reporting.** Saved actions update the project log and documentation state. Enable automatic progress HTML under Settings. Export the evidence index or approved records when needed.

### Muse Glimmer · 20 offline additions

Choose **Muse** in the sidebar or **Orchestra → Muse settings**. The page uses
the **Muse-Glimmer-30B** reference from
[Super Trellis](https://github.com/ornab74/super-trellis/blob/main/forge/muse_engine.py).
You can compare documentation plans and check files you already have without
installing CUDA or opening a provider account.

| Profile | Context | Thinking | Strength | Initial | Maximum |
| --- | ---: | ---: | --- | ---: | ---: |
| Fast (default) | 32,768 | 2,048 | medium | 0 | 16,000 |
| Studio | 65,536 | 8,192 | high | 16,384 | 32,768 |
| Deep | 131,072 | 24,576 | xhigh | 32,768 | 49,152 |

#### Plan a documentation review

- [x] **31 · Compare profiles.** See all five reference fields for Fast, Studio and Deep together.
- [x] **32 · Save an opt-in profile.** Projects without Muse settings start on Fast. Choose Save Studio or Save Deep to change it.
- [x] **33 · Estimate input size.** Choose the saved summary, decision, glossary or a manually entered token count.
- [x] **34 · Reserve context.** Set a margin from 0% to 90% and inspect the segmented context bars.
- [x] **35 · Catch two distinct limits.** See when the request exceeds context or the profile’s output ceiling.
- [x] **36 · Check file allowances.** Compare the plan against the selected file’s available tokens without charging its wallet.
- [x] **37 · Compare duration and cost.** Apply saved throughput, token price and GPU rental rate to each profile.
- [x] **38 · Export a comparison.** Save the current estimates as JSON without the underlying review text or file path.

For a concrete example, set manual input to 1,200, output to 500 and headroom
to 10%. Fast reserves 3,277 tokens and counts 3,748 for the task, leaving
25,743 free. At 50 tokens per second that is about 75 seconds. Text estimates
use four characters per token. The planner counts the full thinking allowance,
treats Maximum as an output limit and shows Initial for reference. These are
planning assumptions. No model is loaded and no bill is incurred.

#### Compare reference data and check local files

- [x] **39 · Freeze a reference manifest.** Export the pinned metadata, source revision and six artifact roles from **Reference**.
- [x] **40 · Compare source declarations.** Read the tracked values in a selected `muse_engine.py` without importing it.
- [x] **41 · Review field changes.** Compare exported JSON and identify changed or missing fields by name.
- [x] **42 · Check base and draft identities.** Compare the GGUFs separately so a matching draft cannot stand in for the base file.
- [x] **43 · Check vision size and digest.** Show the projector revision and require both the pinned length and SHA-256.
- [x] **44 · Check the CUDA archive.** Compare its digest and display the three declared library names. The archive stays compressed.
- [x] **45 · Distinguish source from settings.** Check the full bytes of both Python files separately from the tracked declarations.
- [x] **46 · Monitor or cancel a read.** Watch progress while hashing a selected file. Cancel without saving a partial receipt.

| Check files role | Reference |
| --- | --- |
| `model` | `Muse-Glimmer-30B-KQuant-17GB-Q4_K_M.gguf` from [trellis_forge.py](https://github.com/ornab74/super-trellis/blob/main/forge/trellis_forge.py) |
| `draft` | `dflash-Muse-Glimmer-30B-Q4_K_M.gguf` |
| `vision` | `mmproj-Muse-Glimmer-30B-Q4_K_M.gguf` · 1,400,328,928 bytes |
| `cuda` | `cudart-llama-b12821-bin-ubuntu-cuda-12.8-x64.tar.gz` |
| `engine` | `forge/muse_engine.py` |
| `entropy` | `forge/quantum_entropy.py` |

Source snapshot recorded for this build
`b94e62eb831780c9bf7df7a5c0e3e02ab5d08d9a8278923c3a9a4e5059e1bbf6`

The full JSON manifest contains the expected SHA-256 values, vision revision,
archive URL and CUDA library names. These are reference values from this snapshot.
The two Python file digests cover the exact UTF-8 source copies, including line
endings. A file with a different name can still match by content. A declaration
comparison covers top-level constants and the `quantum_entropy` import only.
It does not establish that the whole file is identical or that any runtime works.

#### Keep the review record

- [x] **47 · Track receipt history.** Keep the last 120 completed comparisons in the project. Double-click a receipt for the observed and expected hashes.
- [x] **48 · Flag outdated references.** Checks from a different manifest are labeled separately from matches and mismatches.
- [x] **49 · Export path-free receipts.** Export role, byte count, time, digests, filename-match flag and result without local paths or file contents.
- [x] **50 · Keep the note’s planning context.** Orchestra shows the profile selected when the Muse review was last edited, even after the active plan changes. The setting does not identify the author of the note.

The same checks are available from the terminal. These commands need Python
with Tk installed but can run without a display. Supply your own local files.

```bash
python3 main.py --studio --muse-manifest > muse-reference.json
python3 main.py --studio --muse-compare muse-reference.json
python3 main.py --studio --muse-compare /path/to/forge/muse_engine.py
python3 main.py --studio --muse-check entropy /path/to/forge/quantum_entropy.py
```

Exit code 0 indicates a match or successful manifest output, 1 indicates a
difference, and 2 indicates a usage or file error. Terminal checks print a
result without changing a project. In the GUI, save your project to retain
receipts. Review Studio never imports the selected modules, downloads weights,
connects to a GPU, or invokes model inference.

### Infinity Loop

Open **Review Studio → Open Infinity Loop** in the desktop launcher, choose
**Infinity Loop** in Studio, or start directly from the terminal.

```bash
python3 main.py --studio --infinity
python3 main.py --studio --infinity existing-report.json
python3 main.py --studio --infinity --project saved.studio.json
```

Use the positional filename to import a report for the first time. Use
`--project` to restore a saved workspace, including its reading position, saved
reviews and history. An encrypted project prompts for its passphrase in the window.

#### Read at your own pace

Choose **Start reading**. In **Context**, use **Save place** to bookmark the
current record and section, or **Mark read + next** to move to the next unread
record. The list wraps around once. **Mark unread** puts the record back.
You can spend as long as you need here without starting a timer.

Use **Save** before closing, or enable encrypted autosave in **Settings**.
When you return, open the project and choose **Return to DB-…**. A record whose
saved text, notes, evidence or decision changed appears under **Changed since read**.
Marking a record read leaves its decision, approval and token ledger alone.

For a long record, use **Section read + next** to complete only the current
section. Studio skips completed sections, wraps once and changes the button to
**Finish record** for the last one. **Reopen section** reverses one mark.
**Mark read + next** still marks the entire record. You can leave several
records unfinished. Choose **In progress** in the Infinity Loop queue to
return to any one of them. Changing the underlying document invalidates its
partial marks. Adding an annotation preserves them.

**Find section** searches within the selected record for literal text, ignoring
case. Results show the first matching passage in each section. Filter by
bookmarks, annotations or reading state. Use the arrow keys to select a result
and Enter to open it. The section map shows progress with the Reading palette,
violet marks for annotations, gold marks for bookmarks and mint for your position.

**Focus** hides the index. Adjust the font with **A−** or **A+**. Click the
words-per-minute control to change the estimate. Minutes remaining use the
whitespace-separated word count of unread sections, rounded up at your chosen
pace. The default is 200 words per minute.

#### Follow a long review

The session controls borrow the time limit and checkpoint pattern from
[Humoid Loop Mode](https://github.com/ornab74/humoid-gui-gemma-4/blob/fc52dc0f62db9d4059696f86ac23230b16fef757/main.py#L5410-L5494).
Choose a preset and click **Start session**. The first check reads the
documentation already in the open workspace. You can then edit notes, attach
receipts and record decisions in the other views. The timer only refreshes
the documentation checklist. It never opens report paths, reruns a scanner,
contacts a model or executes an attachment.

| Preset | Active time limit | When the checklist refreshes |
| --- | ---: | --- |
| One pass | 15 minutes | Once, then the session ends |
| Focus | 45 minutes | Every 15 seconds |
| Shift | 8 hours | Every minute |
| Day | 24 hours | Every 2 minutes |
| Infinity | 7 days | Every 5 minutes |

You can set 1–10,080 minutes, 0–100,000 checks, 5–3,600 seconds between
checks and 0–10,000 consecutive quiet checks. Zero disables the corresponding
count limit. The first active limit ends the session. **Check now** brings
the next check forward. **End** keeps the latest completed checkpoint.

**To pause overnight**, click **Pause**, then **Save** or use an enabled
project autosave. Reopen the saved workspace and press **Resume**. Both the
remaining active time and the wait until the next check are preserved, along
with completed and quiet check counts. A pass interrupted in the middle
restarts from the first record. No work runs while the app is closed.

Saving while running preserves the history and last checked settings. Use
**Pause** before saving to retain the exact timer as well. Opening another
project ends the active session. Canceling an Open, Import or Close dialog
restores the previous timer state. **Continue history** starts a fresh time
window when there is no saved pause.

#### Turn changes into a reading list

The charts count records with at least one prompt in each group. A record
can appear in multiple groups. Click a chart to filter the list. Double-click
a row to open the corresponding workspace. The prompts are reminders. Use
your own judgment about which ones apply to a given record.

| Group | What can produce a prompt |
| --- | --- |
| Basics | Missing owner or summary |
| Evidence | No linked item or no test result with a receipt hash |
| Reviews | Fewer than two recorded verdicts or a disagreement between labels |
| Handoff | Missing closure decision or a closed, undisputed decision awaiting approval |

For example, attach a test receipt in **Capture**, return to the running session
and press **Check now**. **Last changes** shows the edited record. **Cleared**
shows which reminders disappeared. A receipt records the file you linked.
You still decide what its contents establish.

Quiet checks reuse the last result. They count toward session limits and
leave the history untouched. If a saved edit arrives during a pass, Studio
restarts the pass to avoid mixing versions. Charts show the latest 40 changed
checkpoints. **Export trend** saves up to 128 as JSON with UTC timestamps,
counts and fixed labels. It excludes record text, identifiers and hashes.
These checkpoints keep the latest checklist and a history of counts. Use
**Milestone** for a restorable copy of the full review.

The four small charts show how many records still have prompts. The heatmap
below them shows the share **without** prompts in each group. Brighter cells
mean more records have cleared that group. Hover a column to preview its UTC
time and counts. Click to hold a point, use the arrow keys to move and
**Latest** to return to the newest result. Signed changes compare the count
with the preceding retained checkpoint.

#### Saved notes and long-form handoffs

In **Orchestra**, save the review columns before using **Compare**, **Excerpts**
or **Find in project**. Compare measures the proportion of unique three-word
phrases shared across each pair of notes. It shows explicit verdicts separately.
Two notes can share every phrase and still disagree. Excerpts consolidates
matching passages and retains their column and passage numbers. Search ignores
case and shows the first eight matching notes. These views consider the first
8,000 characters per saved note.

In **Reports**, choose **Approved review book** for a Markdown document with
chapters of 20 decisions, a linked contents page and a shared receipt index.
Only approved, closed records with a written decision, a current approval
digest and no structured disagreements qualify. The export includes the full
summary and decision text. Check those fields for sensitive details before
sharing the unencrypted file.

#### 51–70 · Long review checklist

- [x] **51** Open Infinity Loop from either desktop entry point or the command line.
- [x] **52** Reopen a saved or encrypted workspace directly with `--project`.
- [x] **53** Keep an untimed reading list and return to a saved section.
- [x] **54** Advance to the next unread record and wrap to the beginning.
- [x] **55** Revisit previously read records when documentation changes.
- [x] **56** Choose from five session presets and customize the limits.
- [x] **57** Pause, resume, end or bring the next check forward.
- [x] **58** See session status while working on another page.
- [x] **59** Stop after a chosen number of consecutive quiet checks.
- [x] **60** Discard partial passes interrupted by saved changes.
- [x] **61** Check the history digest and match it to the original record set.
- [x] **62** Filter by four clickable documentation charts.
- [x] **63** Separate edited records, newly opened prompts and cleared prompts.
- [x] **64** Follow a prompt into Context, Capture, Orchestra or Reports.
- [x] **65** Export a bounded history of aggregate counts.
- [x] **66** Save encrypted checkpoints to a dedicated local file.
- [x] **67** Compare shared phrases alongside independent verdicts.
- [x] **68** Combine repeated excerpts while keeping source references.
- [x] **69** Search saved reviewer notes and open the matching record.
- [x] **70** Export a chaptered review book with linked receipt references.

#### 71–90 · Gradients, section reading and session recovery

- [x] **71** Display reading progress alongside the seven original layers.
- [x] **72** Combine closure and evidence completeness in one chart.
- [x] **73** Select a separate elevation metric or a flat view.
- [x] **74** Switch among three palettes and move the gradient midpoint.
- [x] **75** Choose a file by clicking a chart or distribution.
- [x] **76** Keep the camera position when switching layers.
- [x] **77** Rebuild historical views from matching full milestones.
- [x] **78** Try the Atlas demo without importing a report.
- [x] **79** Export a static SVG from Reports or the terminal.
- [x] **80** Compare four review groups over up to 128 checkpoints.
- [x] **81** Inspect the time and count changes for an individual checkpoint.
- [x] **82** Save both clocks and the check counters on an explicit pause.
- [x] **83** Restore the prior timer state after canceling a project dialog.
- [x] **84** Keep progress in multiple partially read documents.
- [x] **85** Mark or reopen sections individually and skip completed sections.
- [x] **86** Filter the queue to records in progress.
- [x] **87** Find passages in bookmarked, annotated, read or unread sections.
- [x] **88** Browse large report indexes in groups of 100 records.
- [x] **89** Hide the index, resize the text and set a personal reading pace.
- [x] **90** Detect a saved project selected as an import and direct the user to Open.

### Extra controls and safeguards

- [x] Adjustable gradient midpoint, optional hatching, file-size elevation and compact layout.
- [x] Synchronized terrain, file index, inspector and selected record across workspaces.
- [x] Project-local layout preferences, record pins and section bookmarks.
- [x] Live recalculation of manual token and VRAM inputs with per-model colors.
- [x] Side-by-side decision comparison and milestone replay.
- [x] Review handoff approval that expires when underlying decision data changes.
- [x] Atomic project writes, optional encrypted backups and original-report checksum comparison.
- [x] Portable, aggregate-only printable progress reports and a CSV token ledger.

| Shortcut | Action |
| --- | --- |
| Ctrl / Cmd + F | Find a section in Context |
| Ctrl / Cmd + Enter | Apply the current section button in Context |
| Alt + Left / Right | Previous or next section in Context |
| Ctrl / Cmd + K | Find a file, owner, record or workspace |
| Ctrl / Cmd + I | Import an existing report |
| Ctrl / Cmd + O | Open a saved project |
| Ctrl / Cmd + S | Save a project |
| Ctrl / Cmd + M | Capture a milestone |
| Shift-drag on terrain | Pin records, or paint allowances while the brush is active |
| Escape | End painting |

### Revision comparison and privacy

**Chronicle → Compare new report** matches records by path and source identifier.
Without an identifier, the key uses path, rule, line and title. Both sets must
be identical and unambiguous. The operation preserves the prior milestone,
updates reported severity and records the incoming status. Local decisions and
original text remain intact. Import a changed record set as its own project.

A project can hold up to 100 milestones. The full-project limit is 100 MiB and a
single uncompressed checkpoint is limited to 48 MiB. The app can read earlier
Studio v1 project files. Count-only milestones from that version support comparison,
without full state restoration.

**Save to vault** stores project versions as chunked AES-GCM rows in the local
SQLite vault. **Open vault** lists recent saved projects, and **Import old
project** reads a legacy file and immediately stores the decoded project in
the vault. **Settings → Enable vault autosave** writes a new encrypted version
after saved edits and changed checkpoints. Opening another project stops its
automatic updates. Review exports and Orchestra exchanges are also kept in
the vault; the GUI opens a decrypted, copyable preview without writing a file.
Back up the vault and its master key together. Original legacy files and other
pre-existing plaintext copies require separate cleanup.

### Receipts

The standalone receipt command records the file size, SHA-256 and 1 MiB block
hashes for an existing report and optional tests and review notes. Creation
saves an encrypted receipt and prints its vault reference. Supply the same roles
on both commands. The check command can also read an existing legacy file.

```bash
receipt_ref=$(python3 main.py --receipt create receipt.json --report report.json --tests results.xml --review notes.md)
python3 main.py --receipt check "$receipt_ref" --report report.json --tests results.xml --review notes.md --page 1
```

A receipt check covers all bytes even when showing one page. Exit codes are 0
for a match, 1 for a mismatch and 2 for a usage or I/O error. The GUI’s file
receipt export is a separate index format. A digest confirms byte consistency
with the reference. It cannot establish that tests passed or that a reported
issue is valid.

If a window cannot open, check that the same interpreter can open
`python3 -m tkinter` on your desktop.

## Existing scanner interfaces

`main.py` also launches the three existing scanner interfaces. Its scanner core runs
14 local evidence engines without executing target code or sending source
off-machine.

```bash
python3 main.py --cli /path/to/project
python3 main.py --tui /path/to/project
python3 main.py --gui
python3 main.py --cli . --format sarif --output daybreak.sarif
python3 main.py --cli . --severity medium --fail-on high
python3 main.py --list-engines
python3 main.py --list-ideas
```

- `--cli` provides stable output, encrypted report and baseline artifacts, engine filters,
  concurrency controls, and CI exit gates. Omitting a mode remains a backwards-
  compatible alias for CLI mode. `--output` is a vault label; the command prints
  an artifact reference and does not create a file at that path.
- `--tui` opens an interactive dashboard with severity counts, keyboard navigation,
  responsive finding details, redacted source context, live rescans, severity and
  confidence filters, text search, three sort modes, baseline visibility, and
  timestamped JSON/SARIF vault export. Press `?` inside it for help.
- `--gui` launches one unified green Operations shell. The former standalone
  workbench is embedded there, so Command Center, **Local Super Scan**, KVMCTF
  Lab, Vector Workbench, credentials, providers, and the Gradient Atlas no
  longer open competing blue/green applications. **Self-scan Daybreak →
  Gradient Atlas** runs the same 14 deterministic engines as CLI/TUI without
  transmitting source, saves an encrypted review artifact, and opens that evidence
  in the Atlas in the same window. A clean scan is represented as coverage
  evidence rather than fabricated findings or proof that no vulnerability
  exists.

## Visual tour

These screenshots are real demonstration runs against this repository. They illustrate the
workflow and presentation, not a claim that every highlighted condition is exploitable.

### 1. Deep source review and verified candidate diff

![Daybreak Deep Source Review showing a line-highlighted GitHub Actions finding and a separately verified candidate patch](./screenshot1.png)

The Deep Source Review workspace keeps three artifacts adjacent but logically separate:

- **Finding evidence** identifies the smallest locally validated source span, severity,
  confidence, security impact, and remediation objective.
- **Source context** highlights the cited lines in the exact bounded snapshot that was sent
  for review. Treat the highlight as a review pointer—not proof of exploitability.
- **Verified candidate diff** is displayed only after local diff validation and an independent
  model verification stage approve its structure and stated security goal. “Verified” means
  the candidate passed those bounded checks; it does not mean the patch is production-safe.

In this demonstration, mutable GitHub Action tags were identified as a build-provenance risk.
The proposed diff replaces them with full commit identifiers while preserving workflow inputs.
Daybreak does not apply the patch, commit it, push it, or approve deployment.

### 2. Source-first manifest triage

![Daybreak Manifest workspace showing file-level review priority and bounded deep-review progress](./screenshot2.png)

The Manifest workspace first transmits metadata—not source contents—to assign review priority.
When **Deep source review + verified patch** is enabled, only bounded MEDIUM/HIGH source
candidates proceed to content review. Production implementation is considered before tests,
configuration, and workflow files. The progress ledger records every reviewed candidate and
the number of findings that survived local line-span and confidence validation.

LOW in this view means low *review priority from the available evidence*. It is not a security
certification. Likewise, zero validated findings means the bounded review produced no claim
meeting its evidence threshold; it does not establish absence of vulnerabilities.

### 3. Deterministic Local Super Scan

![Daybreak Local Super Scan showing five CI supply-chain findings with exact paths, remediation guidance, and fingerprints](./screenshot3.png)

Local Super Scan executes fourteen deterministic evidence engines without an API key and
without transmitting repository content. Each result includes an engine/rule identifier,
location, confidence, redacted evidence, remediation guidance, and stable fingerprint.
The screenshot uses repository-wide coverage and therefore reports mutable GitHub Action tags.
For day-to-day code work, select **Application source**; use **CI / infrastructure** for
workflows and deployment files, or **Full repository** for release-gate coverage.

SARIF is intended for code-scanning ingestion; JSON preserves the complete Daybreak result
document. A fingerprint baseline records an explicitly accepted result but does not fix it.

### 4. Current dependency and CVE evidence

![Daybreak Dependencies workspace showing normalized PyPI requirements, current-risk ratings, advisory evidence, and a safer version floor](./screenshot4.png)

The Dependencies workspace parses a selected manifest or lockfile locally, preserves its
ecosystem identity, and distinguishes exact pins from constraints. In this demonstration,
**Current packages/CVEs** mode suppresses future forecasting and concentrates API work on
present advisory applicability. A MEDIUM result receives a second evidence pass that records:

- the normalized registry identity (`pypi:cryptography` rather than an ambiguous bare name);
- whether the supplied constraint can select an affected version;
- evidence confidence and the conditions limiting that conclusion;
- a concrete defensive action and the smallest established safer version floor.

Layer-1 MEDIUM/HIGH values are labeled **TRIAGE** when an evidence dossier is scheduled. The
dossier returns `applicable` plus a schema-validated **FINAL CURRENT** rating. If an exact pin is
newer than every confirmed affected range, the final rating must be LOW; the schema rejects a
non-applicable advisory that attempts to retain MEDIUM/HIGH.

The screenshot contains a constraint, not a resolved lock. Consequently, the conclusion is
about versions the resolver *may* select. Confirm the running artifact, build method, transitive
graph, platform, and linked native libraries before treating the result as deployment impact.
Use **Future horizon only** for control-planning forecasts, or **Current + future** when both
questions justify the added latency and API use.

## Safe operating procedure

Daybreak is a defensive decision-support system. Its models and regex engines are deliberately
not security authorities. Use the following control sequence for repositories you own or are
explicitly authorized to assess:

1. **Establish scope and authorization.** Select the narrowest authorized repository or file.
   Exclude unrelated secrets, customer data, generated artifacts, and third-party code you are
   not permitted to transmit or assess.
2. **Start locally.** Run Application Source first, then CI/Infrastructure. Local results are
   fast, reproducible triage signals and reveal obvious boundaries before any source leaves the
   machine.
3. **Use exact dependency state.** Prefer lockfiles and production SBOMs over broad version
   ranges. A range describes what a resolver may choose, not what is deployed.
4. **Minimize transmission.** Leave deep review disabled until metadata triage identifies a
   justified candidate. Enabling deep review intentionally sends bounded source snapshots to
   the configured API project. Review organizational data-handling requirements first.
5. **Challenge every finding.** Confirm package identity, installed version, attacker-controlled
   input, reachable sink, existing guards, privileges, and realistic impact. Confidence is an
   evidence-quality signal—not exploit probability.
6. **Treat forecasts as scenarios.** Future LOW/MEDIUM/HIGH ratings are control-planning bands,
   never evidence of a zero day. Unknowns add uncertainty rather than risk charge; the local
   entropy gate can downgrade unsupported model escalation.
7. **Review diffs manually.** Inspect the entire patch and surrounding code, verify every action
   commit against its upstream release when applicable, run formatting/static analysis/tests,
   rebuild in an isolated environment, and rescan the resulting diff.
8. **Require independent approval.** A different authorized reviewer should approve security
   changes before merge. Use protected branches, least-privileged CI tokens, immutable action
   pins, and environment approval gates.
9. **Handle secrets as compromised evidence.** If a credential appears in output, revoke and
   rotate it; redaction in the report does not undo earlier exposure. Never paste API keys into
   prompts, reports, screenshots, issues, or commits.
10. **Preserve an audit trail.** Retain the selected scope, scanner version, mode, model, exact
    dependency state, report, human disposition, tests, and final reviewed diff. Re-run the scan
    after meaningful source, dependency, build, or infrastructure changes.

### Trust boundaries and interpretation

| Surface | Runs locally | May transmit content | Safe interpretation |
|---|---:|---:|---|
| Local Super Scan | Yes | No | Deterministic candidate evidence within enabled rules |
| Manifest triage | Metadata preparation is local | Paths/types/sizes may be sent | Review priority, not vulnerability existence |
| Deep Source Review | Snapshot validation is local | Selected bounded source is sent | Evidence-backed candidate requiring human validation |
| Dependency evidence | Lockfile parsing is local | Normalized package specifications are sent | Advisory applicability depends on exact deployed state |
| Future-risk horizon | Entropy gate is local | Package evidence may be retrieved/processed | Comparative planning forecast, never a predicted CVE |
| Candidate patch | Structural checks are local | Finding, source, and diff are sent | Unapplied proposal requiring tests and approval |

Use a dedicated API project and least-privileged key. Store it through the encrypted setup flow
where the platform credential vault is available; do not commit `.env` files or screenshots
containing credentials. The **API READY** indicator confirms key availability only—it does not
prove billing, model entitlement, organizational approval, or authorization to scan a target.

## Applying Daybreak to secure a repository

Daybreak is most effective as a sequence of progressively more expensive evidence gates. It is
not intended to replace compiler diagnostics, tests, dependency resolution, specialist static
analysis, penetration testing, threat modeling, or human review. Its role is to connect these
activities into an evidence-preserving decision pipeline.

```mermaid
flowchart LR
    A[Authorized repository] --> B[Local 14-engine scan]
    B --> C{Candidate evidence?}
    C -- No --> D[Record bounded clean result]
    C -- Yes --> E[Human triage]
    A --> F[Manifest metadata]
    F --> G[Source-first priority gate]
    G --> H[Bounded deep source review]
    A --> I[Lockfile or SBOM]
    I --> J[Current advisory evidence]
    I --> K[Prospective entropy gate]
    E --> L[Minimal candidate diff]
    H --> L
    J --> L
    L --> M[Structural diff validation]
    M --> N[Independent adversarial verification]
    N --> O[Human review + isolated tests]
    O --> P[Diff rescan]
    P --> Q{Approved?}
    Q -- Yes --> R[Protected merge]
    Q -- No --> S[Reject or revise]
```

### Repository onboarding model

1. **Define the security envelope.** Document owners, authorized targets, protected assets,
   attacker capabilities, trust boundaries, excluded data, and required security properties.
   Keep third-party systems outside scope unless their license and your authorization permit
   assessment.
2. **Create an immutable observation point.** Scan a named commit or clean worktree. Capture the
   commit identifier, scanner version, selected engines, model, dependency lock hash, operating
   mode, and time. Without this, later findings cannot be reproduced reliably.
3. **Run local profiles separately.** Application Source answers a different question from
   CI/Infrastructure. Separating them prevents workflow hygiene from hiding application defects
   while preserving both result sets for the final gate.
4. **Resolve dependencies exactly.** Generate the ecosystem-native lockfile in a trusted build
   environment. Compare the lockfile to the deployed SBOM; scanners cannot infer runtime state
   from a broad manifest alone.
5. **Escalate minimally.** Start with metadata and deterministic evidence. Transmit only the
   source files necessary to resolve a concrete question, never the repository by default.
6. **Validate causal reachability.** A dangerous function is not automatically a vulnerability.
   Establish an attacker-controlled source, propagation path, reachable sink, missing or broken
   guard, required privilege, and plausible impact.
7. **Patch the invariant, not the symptom.** State the security property that must hold after
   remediation. Prefer a narrow patch that restores that property without broad exception
   handling, unsafe fallback behavior, or unrelated refactoring.
8. **Test adversarially.** Add a regression that fails before the fix and passes afterward,
   boundary and malformed-input tests, and ordinary compatibility tests. Run them in an isolated
   environment with no production credentials.
9. **Rescan the final diff.** Scan the exact patch that will merge. A safe proposal can become
   unsafe after conflict resolution, formatting, generated-code updates, or dependency changes.
10. **Operate the control.** Assign advisory ownership, patch SLAs, exception expiry, artifact
    provenance checks, and periodic rescanning. Repository security is a maintained process, not
    a one-time score.

### Deployment patterns

| Repository type | Start with | Escalate when | Required independent evidence |
|---|---|---|---|
| Web/API service | Application Source + lockfile | Input reaches auth, database, filesystem, parser, template, or network sink | Route tests, authorization matrix, integration tests, deployed SBOM |
| CLI/developer tool | Application Source + CI | Arguments or project files reach shell, archive, path, plugin, or update logic | Malicious fixture corpus, sandbox tests, release provenance |
| Library/SDK | Full Repository + supported-version matrix | Public API crosses serialization, crypto, transport, callback, or native boundary | Compatibility matrix, API invariant tests, downstream impact review |
| Infrastructure repository | CI/Infrastructure | Workflow token, cloud identity, artifact, secret, or deployment boundary changes | Policy-as-code, least-privilege diff, ephemeral-environment plan |
| Monorepo | Per-component scans + shared CI | A finding crosses package ownership or privilege boundaries | Component owners, dependency graph, affected-build calculation |
| Security-sensitive parser | Source Review + fuzz corpus | Untrusted bytes reach memory-unsafe or highly stateful parsing logic | Fuzzing, resource caps, sanitizers, differential tests |

## Entropy-bounded prospective-risk mechanics

The prospective-risk system is a classical NumPy calibration layer. It is not quantum
computing, a probability of compromise, or a predictor of undisclosed vulnerabilities. Its
purpose is narrower: prevent a language model from converting generic concern, repeated claims,
or missing deployment information into an unjustified MEDIUM/HIGH horizon rating.

For evidence signal \(i\), the initial charge is:

$$
q_i = \operatorname{clip}(s_i,0,1)\operatorname{clip}(c_i,0,1)
$$

where \(s_i\) is claimed strength and \(c_i\) is evidence confidence. Signals belong to exactly
one locality: capability \(C\), exposure \(E\), resilience \(R\), or trajectory \(T\).
Unknown facts create no positive charge.

### 1. Locality repulsion

Evidence text is transformed locally into a deterministic signed feature vector using bounded
feature hashing. Within the same polarity and locality, the maximum cosine similarity to an
accepted signal is \(\rho_i\). Retained charge is:

$$
q_i' = q_i\left(1-0.82\operatorname{clip}(\rho_i,0,1)\right)
$$

Thus, copying one claim ten times cannot emulate ten independent facts. Feature hashing is used
for bounded local deduplication, not semantic truth determination; collisions and paraphrase
misses remain possible.

### 2. Contradiction capacitors

Positive and opposing charges are accumulated separately inside each locality:

$$
S_d=\sum q_{i,d}^{'+},\qquad O_d=\sum q_{i,d}^{'-}
$$

The unresolved contradiction charge and flowing charge are:

$$
K_d=\min(S_d,O_d),\qquad N_d=\max(0,S_d-O_d)
$$

The mechanism retains disagreement as uncertainty instead of averaging it into artificial
confidence. Mitigating or contradictory evidence can reduce a charge, but cannot create a
negative risk assertion.

### 3. Evidence charge lattice

Each locality is capped and weighted:

$$
D_d=w_d\min(1,N_d),\qquad
(w_C,w_E,w_R,w_T)=(1.0,1.0,0.8,0.65)
$$

Let \(z_d=D_d/w_d\), and let \(M\) be a fixed directed coupling matrix with a zero diagonal.
The lattice corroboration term is:

$$
L=\frac{1}{4}\sum_d z_d\left(\sum_j z_jM_{j,d}\right)
$$

Multiplication by destination charge means the lattice cannot populate an empty locality. A
capability signal can strengthen an already evidenced exposure relationship, but it cannot
invent reachability.

### 4. Diversity entropy and bounded charge

For active localities \(A=\{d:D_d\ge0.18\}\), define
\(p_d=D_d/\sum_{j\in A}D_j\). Normalized diversity entropy is:

$$
H=-\frac{\sum_{d\in A}p_d\ln p_d}{\ln 4}
$$

The pre-supercharge value is approximately:

$$
Q=\operatorname{clip}_{[0,1]}\left[
\frac{\sum_{d\in A}D_d}{\sum_dw_d}
(0.72+0.28H)(0.65+0.35c_f)
\right]
$$

The implementation applies the diversity and confidence terms multiplicatively to the base
fraction, then adds at most \(0.10\) from lattice corroboration and subtracts at most \(0.18\)
from stored contradiction charge. The expanded implementation form is:

$$
Q=\operatorname{clip}_{[0,1]}\left[
\frac{\sum D_d}{\sum w_d}(0.72+0.28H)(0.65+0.35c_f)
+\min(0.10,0.35L)-\min(0.18,0.20\sum K_d)
\right]
$$

### 5. Bridge-gated supercharge

Supercharge is permitted only when capability and exposure both have at least \(0.45\) charge,
three or more localities are active, and \(H\ge0.55\). Then:

$$
Q_s=\min(1,1.18Q+0.08)
$$

Otherwise \(Q_s=Q\). Even a supercharged result cannot exceed the model’s requested band; the
local gate is allowed to downgrade, never upgrade. A current LOW rating at a one-month horizon
remains LOW unless \(Q_s\ge0.82\).

| Horizon | MEDIUM gate | HIGH gate |
|---:|---:|---:|
| 1 month | 0.72 | 0.92 |
| 6 months | 0.66 | 0.89 |
| 12 months | 0.61 | 0.86 |
| 36 months | 0.56 | 0.82 |

Longer horizons lower the gate modestly because constraint aging and patch latency have more
time to become observable. Time itself supplies no charge: trajectory requires a concrete,
falsifiable mechanism and present evidence.

```mermaid
stateDiagram-v2
    [*] --> LOW
    LOW --> LOW: absent bridge / correlated evidence / unknowns
    LOW --> MEDIUM: Q crosses horizon gate + C↔E bridge
    MEDIUM --> LOW: contradiction or mitigation discharges surface
    MEDIUM --> HIGH: high gate + 3 localities + entropy + supercharge
    HIGH --> MEDIUM: controls reduce residual charge
    HIGH --> LOW: evidence invalidated or reachability removed
```

## Predictive patch mechanics

Predictive patching means anticipating how a proposed remediation could fail under future
callers, inputs, dependencies, and maintenance—not predicting that a vulnerability will occur.
Daybreak models a patch as a candidate transformation \(P:S\rightarrow S'\) over source snapshot
\(S\). A candidate is displayable only when bounded gates hold:

$$
A(P)=G_{path}\land G_{scope}\land G_{syntax}\land G_{lines}\land V_{root}\land V_{regression}
$$

- \(G_{path}\): exactly one expected relative file; no traversal, rename, creation, or deletion.
- \(G_{scope}\): the change addresses the stated remediation invariant rather than unrelated
  cleanup.
- \(G_{syntax}\): the artifact is structurally a unified diff with coherent headers and hunks.
- \(G_{lines}\): changed-line count remains below the local cap.
- \(V_{root}\): independent verification concludes the patch addresses the root cause.
- \(V_{regression}\): no obvious new injection, secret, unsafe fallback, or trust-boundary
  regression is identified from the supplied snapshot.

This predicate is necessary but insufficient. Compilation, tests, fuzzing, runtime policy,
dependency compatibility, and human approval remain outside the model verifier’s proof boundary.

```mermaid
sequenceDiagram
    participant H as Human operator
    participant L as Local validator
    participant R as Review model
    participant P as Patch model
    participant V as Independent verifier
    participant CI as Isolated CI
    H->>L: Select authorized file/scope
    L->>R: Bounded numbered snapshot
    R-->>L: Structured finding + exact span
    L-->>H: Validated evidence
    H->>P: Request candidate remediation
    P-->>L: One-file unified diff
    L->>V: Source + finding + candidate
    V-->>H: Approve/reject with blockers
    H->>CI: Manually reviewed candidate
    CI-->>H: Tests, analyzers, rescan evidence
    H->>H: Final accountable decision
```

## Development with Codex and Daybreak Blue

Daybreak Super Scanner is an independent project, not an official OpenAI security product. Its
implementation was developed iteratively in a Codex workspace: the human operator supplied the
security goals and accepted tradeoffs; Codex inspected and edited the repository, ran tests,
reproduced failures, and converted feedback into reviewable changes. Daybreak Blue was used as a
defensive security reasoning perspective where available. Model output remained advisory; local
Python validation, tests, and operator decisions defined what entered the codebase.

That development loop mirrors documented Codex engineering workflows: understanding codebases,
running authorized deep security scans, reviewing code changes, remediating reviewed findings,
and iterating through scored improvement loops. See the
[official OpenAI Codex use cases](https://learn.chatgpt.com/use-cases) for the current product
descriptions. Model availability in Codex does not imply that the same model identifier is
provisioned for an API project; the GUI therefore treats API model access as a separate runtime
capability.

```mermaid
flowchart TD
    U[Human security objective] --> C[Codex repository analysis]
    C --> D[Daybreak Blue defensive reasoning perspective]
    D --> E[Small implementation proposal]
    E --> T[Local compile + deterministic tests]
    T --> X{Evidence passes?}
    X -- No --> C
    X -- Yes --> R[Human review]
    R --> A{Accept tradeoff?}
    A -- Revise --> C
    A -- Yes --> K[Repository change]
```

The concept emerged through repeated correction rather than one prompt: Python-only dependency
input became a multi-ecosystem lockfile layer; sequential web dossiers became gated concurrent
depth modes; speculative one-month MEDIUM forecasts produced the entropy-bounded calibration
surface; workflow-only local output led to separated scan profiles; and source-review ordering
became source-first with direct file selection. This history is important: each architecture
element addresses an observed failure mode, but none should be mistaken for formal verification.

### Reproducing the development discipline

- Ask Codex to inspect before changing and require an evidence-backed explanation of the current
  behavior.
- Keep each requested change bounded; review local diffs and preserve unrelated user work.
- Encode every repaired invariant as a deterministic regression test where practical.
- Use a second security review path for candidate patches, then test independently of both model
  passes.
- Do not grant a model merge, deployment, credential, disclosure, or target-authorization
  authority merely because it generated a convincing explanation.
- Record false positives and false negatives as calibration fixtures. A scanner improves through
  measured error correction, not by increasing severity or verbosity.

## Security interpretation limits

Daybreak cannot prove a repository secure. Static text patterns miss dataflow and runtime state;
models can hallucinate evidence or overlook guards; advisory sources can be incomplete; version
ranges do not reveal installed artifacts; generated diffs can break behavior; and future-risk
bands are heuristic planning outputs. Native code, generated code, macros, build-time behavior,
plugins, environment configuration, external services, and deployment identity can alter the
real attack surface substantially.

Use findings as hypotheses with preserved evidence. The strongest conclusion Daybreak can make
is bounded: under the selected scope, inputs, versions, enabled engines, source snapshot, model,
and confidence gates, a specific candidate did or did not survive the configured review process.

Local Super Scan separates **Application source**, **Full repository**, and
**CI / infrastructure** profiles so workflow hygiene cannot monopolize application-code
results. Findings are grouped by engine; a clean result lists completed engines and examined
files instead of presenting an empty panel. Deep Source Review can now inspect a directly
selected file, while project review ranks production implementation ahead of tests, metadata,
configuration, and GitHub workflows.

On first launch, a two-step startup flow explains local-only and AI-assisted modes,
then optionally stores the API key with AES-GCM. By default, the master key remains
in an owner-only local file so headless Linux and Chromebook containers do not open
a desktop-keyring unlock dialog. OS-keyring integration is an explicit opt-in stored
in SQLite and can be changed under **Settings → Credential vault behavior**. Operators
may continue without a key and use the deterministic scanner. The wizard can be
reopened from the main toolbar.

Six live GUI themes are included: Daybreak Midnight, Cyber Neon, Violet Horizon,
Solar Flare, Arctic Light, and High Contrast. Theme changes restyle the workbench
and startup wizard without restarting the application.

The v3.6 workbench uses a compact command header: connection state and setup actions
sit beside the product identity, model and theme share one toolbar, scan options are
grouped together, and manual API-key editing stays collapsed until requested. This
keeps the tab workspaces focused on scan inputs and evidence.

## Multi-ecosystem dependency intelligence

The dependency workspace accepts exact lockfiles and manifests without executing package
manager code. Supported sources include Python requirements, Pipfile/Poetry/uv; npm,
TypeScript and JavaScript package-lock/yarn/pnpm; Rust Cargo; Go modules; Dart/Flutter;
PHP Composer; Ruby Bundler; NuGet/Paket; Maven/Gradle; Swift Package Manager and CocoaPods;
plus Conan and vcpkg for C/C++. Records are normalized as
`ecosystem:package==version`, preserving the registry identity and the distinction between
an exact resolved pin and a version constraint.

Its scan-mode selector supports **Current packages/CVEs**, **Future horizon only**, and
**Current + future**. Unselected deep-analysis stages are not called: current-only skips the
forecast and entropy-surface review, while future-only skips current-CVE evidence expansion.

Dependency depth defaults to **Fast**, which performs one batched classification plus local
entropy calibration and skips verbose per-package web dossiers. **Balanced** runs escalated
dossiers with up to four bounded concurrent workers; **Exhaustive** uses two workers to reduce
API pressure. Progress reports every completed dossier. Cancel closes the active HTTP pool,
cancels queued work without waiting, and interrupts retry backoff.

## Cross-platform builds

`.github/workflows/build.yml` checks the publication boundary and produces a
single unified `DaybreakScanner` executable for Windows x86-64, Linux x86-64, macOS
Apple Silicon, and macOS Intel. Each artifact supports `--cli`, `--tui`, and `--gui` and
is retained by GitHub Actions for 14 days. Tagged builds run the same hardened pipeline.

The GUI model dropdown supports:

- `gpt-5.6-terra` for standard API projects and full scanner functionality.
- `daybreak-blue-latest` for API projects separately approved and provisioned for
  the Daybreak program.

The selected model applies consistently to dependency triage, dependency evidence,
source review, patch generation, and adversarial patch verification. If it returns
`model_not_found`, the existing compatibility fallback remains available.

Reports support text, JSON, SARIF 2.1.0, and standalone HTML. Stable finding
fingerprints make accepted-risk baselines reproducible:

```bash
python3 main.py --cli . --write-baseline daybreak-baseline.json
python3 main.py --cli . --baseline-vault vault:scanner-exports:<id>
```

Use the reference printed by the first command in place of the example
`vault:scanner-exports:<id>`. `--baseline` still imports an existing JSON file.

Use `# daybreak: ignore` on a line for a narrow, reviewable local suppression.
Run `python3 main.py --help` for engine selection, concurrency, file limits, and
CI exit-gate options. `--confidence 0.8` can suppress lower-confidence heuristic
signals consistently in CLI reports and at TUI startup.

The 15-item experimental research track is documented in `EXPERIMENTS.md`. These
ideas are intentionally separated from production findings until they pass the
promotion gate described there.

## HTTP transport resilience

Remote AI stages use one explicit pooled `httpx.Client` with separate connect,
read, write, and pool timeouts. A single bounded retry layer handles connection
failures and HTTP 408/409/425/429/5xx responses, honors `Retry-After` and
`retry-after-ms`, adds exponential jitter, caps total backoff, and stops promptly
when the operator cancels. Authentication, permission, and malformed requests are
never retried. Configure it with:

```bash
export DAYBREAK_HTTP_ATTEMPTS=5
export DAYBREAK_HTTP_BASE_DELAY=0.6
export DAYBREAK_HTTP_MAX_DELAY=15
export DAYBREAK_HTTP_DELAY_BUDGET=45
export DAYBREAK_HTTP_CONNECT_TIMEOUT=5
export DAYBREAK_HTTP_READ_TIMEOUT=90
export DAYBREAK_HTTP_WRITE_TIMEOUT=30
export DAYBREAK_HTTP_POOL_TIMEOUT=5
```

## Legacy layered AI GUI

This version turns the original metadata/dependency triage client into a gated multi-stage defensive review pipeline.

## Pipeline

1. **Layer 1 — Triage Router**
   - Dependencies: LOW / MEDIUM / HIGH likelihood for exact pins or declared version ranges.
     Range analysis never pretends the installed version is known.
   - Dependencies also receive a separate prospective risk band over a configurable
     1-, 6-, 12-, or 36-month horizon.
   - Manifest: LOW / MEDIUM / HIGH **review priority only** from metadata.
2. **Layer 2 — Source Security + Line Highlighting Agent**
   - Runs only on reviewable MEDIUM/HIGH manifest files.
   - Reads bounded UTF-8 source locally, with root containment, symlink rejection, extension allowlist, byte and line caps.
   - Returns structured findings with validated `line_start` / `line_end` and confidence gates.
   - The UI highlights only locally validated spans.
3. **Layer 3 — Security Diff Agent**
   - Receives one finding and the exact source snapshot.
   - Proposes a one-file unified diff; never applies it.
4. **Layer 4 — Adversarial Diff Verifier**
   - Independently checks root-cause coverage, scope, and security regressions.
   - Candidate diffs are shown only when both local structural validation and the verifier approve them.

## Important changed boundary

The original manifest path was metadata-only. This version keeps Layer 1 metadata-only, but **Layer 2 intentionally transmits the content of selected MEDIUM/HIGH source files to the configured model**. Deep review is opt-in via the UI checkbox and is bounded to a small allowlisted set.

## Safety properties

- Source/comments/filenames/custom prompts/prior-model output are explicitly treated as untrusted data.
- Source is never executed.
- Findings are confidence-gated and line spans are locally range-validated.
- Deep review rejects symlinks, binary/NUL files, path escape, oversized files, unsupported extensions.
- Patch proposals cannot create/delete/rename files, use absolute/traversal paths, or exceed the changed-line cap.
- Patches are **not automatically applied**.
- A separate verifier can reject a structurally valid diff.
- Dependency MEDIUM/HIGH results receive a second evidence-analysis pass instead of source highlighting.
- Prospective dependency ratings estimate latent-vulnerability exposure from observable
  attack-surface and maintenance drivers. They never claim a zero day exists, fabricate a
  future CVE, or present the band as a numeric probability. Escalated forecasts include
  confidence, uncertainty, preventive controls, and monitoring triggers.
- Advanced escalated forecasts add a four-point temporal curve, inherent-versus-residual
  control analysis, an evidence/inference/unknown ledger, three fixed stress scenarios,
  and measurable early-warning indicators. Local schema invariants reject internally
  inconsistent forecast structures before the GUI displays them.
- Prospective ratings pass through a deterministic entropy-bounded surface gate. Evidence is
  charged across capability, exposure, resilience, and trajectory localities; duplicates decay,
  unknowns contribute nothing, and a capability-to-exposure bridge is mandatory for escalation.
  One-month LOW outlooks therefore remain LOW unless unusually strong independent present-day
  evidence crosses a higher short-horizon gate. A bounded supercharge activates only when three
  or more independent localities genuinely compound—it is calibration, not a vulnerability
  probability or a claim about an undisclosed flaw.
- Three NumPy-native surface operators refine that gate: a cross-locality evidence lattice
  permits only corroborating propagation, signed feature-space repulsion suppresses repeated
  claims, and contradiction capacitors retain opposing evidence as unresolved uncertainty
  instead of averaging it away. All matrices are fixed, bounded, local, and inspectable.

## Install

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

For a reproducible installation using the exact dependency set tested by this repository:

```bash
python -m pip install -r requirements.lock.txt
python -m pip check
python main.py --gui
```

`requirements.txt` contains the maintained direct dependency policy;
`requirements.lock.txt` freezes the complete tested CPython 3.11 environment. The current
security floor pins `cryptography==50.0.0`. The committed lock prevents version drift but does
not contain distribution hashes because it was captured from an installed environment. For a
release-grade supply-chain lock, regenerate it in trusted CI with artifact hashes and review the
resulting transitive and platform-marker changes before merge.

### Model configuration

The GUI also supports encrypted provider profiles through **Provider settings**. A profile
contains the provider label, HTTPS base endpoint, exact model identifier, protocol dialect,
and API key. The complete JSON profile is encrypted as a single AES-256-GCM authenticated
blob before SQLite receives it; SQLite stores only an integer ID, random nonce, ciphertext,
and timestamp. Daybreak uses an owner-only local master-key file (0700 parent directory,
0600 key) by default and still stores each profile as an AES-256-GCM authenticated
ciphertext. OS-keyring integration is opt-in because Secret Service backends can display an
unlock prompt in Chromebook and headless Linux containers. The non-secret preference is the
`security.os_keyring_enabled` row in the vault's `app_settings` table and is exposed under
**Settings → Credential vault behavior**. Enabling it mirrors the existing file key instead
of silently replacing it, so existing ciphertext remains decryptable. This means even
endpoint and model metadata are not exposed as plaintext database columns, though local-key
mode inherits the security of the local user account and disk.

Built-in starting points are:

- OpenAI Responses API (`https://api.openai.com/v1`).
- DigitalOcean Gradient's OpenAI-compatible endpoint
  (`https://inference.do-ai.run/v1`) with its documented `kimi-k2.5` model ID.
- Meta Model API / Muse Spark 1.1 and custom OpenAI-compatible services. For these,
  copy the exact endpoint and model ID issued by the provider console. Daybreak deliberately
  does not invent preview routing identifiers.

`Kimi K3` is not hard-coded because no verified provider identifier is currently available.
When a provider exposes it, select **Custom OpenAI-compatible** and enter the exact model ID
shown by that provider. This avoids silently routing sensitive repository material to a
lookalike hostname or an unintended model.

Before saving and again before use, Daybreak requires HTTPS, removes no security-relevant URL
components, rejects embedded credentials/query strings/fragments, resolves DNS, and blocks
loopback, private, link-local, multicast, reserved, and unspecified destinations. HTTP
redirects remain disabled. Non-OpenAI providers use strict JSON-schema Chat Completions;
provider-side web search is disabled because compatible wire formats do not imply compatible
tool semantics. If a provider does not implement strict structured output, the scan fails
closed instead of accepting unvalidated prose.

Operationally, use a provider key limited to inference, keep provider-side retention disabled
where available, select only repositories you are authorized to transmit, and rotate the key
after any suspected workstation or vault compromise. Endpoint validation reduces accidental
SSRF and misrouting but cannot prove how a remote provider stores prompts or governs its
models; review that provider's current privacy, residency, logging, and retention terms.

The default model is `gpt-5.6-terra`, which supports the Responses API,
structured outputs, reasoning, and web search. Override all stages with
`DAYBREAK_MODEL`, or individual stages without changing code:

```bash
export DAYBREAK_TRIAGE_MODEL="your-model"
export DAYBREAK_REVIEW_MODEL="your-model"
export DAYBREAK_DIFF_MODEL="your-model"
export DAYBREAK_VERIFY_MODEL="your-model"
```

If the API project is not provisioned for the configured model, the application
handles `model_not_found` once and uses `gpt-4.1-mini` for the remainder of that
session. Override this compatibility fallback with
`DAYBREAK_FALLBACK_MODEL="your-model"`. Only model-availability errors trigger it;
authentication, billing, permission, and invalid-request failures remain visible.

## BountySubmission workspace

The unified `main.py --gui` application includes a **BountySubmission** page for
HackerOne/Bugcrowd read-only synchronization, engagement and scope ledgers, run
surfaces, report drafts, a report library, bounded context retrieval, and a
chromographic memory view. CLI and GUI use the same revisioned SQLite index,
so CLI changes appear in the open dashboard automatically. Report, scope, and
memory text resides in the local AES-GCM vault; retrieval ranks authenticated
cards in memory without a plaintext search index. See [the BountySubmission
guide](docs/bounty-submission.md).

### Task-aware agent fleet

Open **BountySubmission → POC Fleet**, or launch that page directly:

```bash
python3 main.py --studio --poc-fleet
```

1. Select an engagement and check the **Active task objective**. The fleet uses
   the selected engagement, or the Studio's current objective when no engagement
   is selected. The objective remains editable before launch.
2. Choose the **Local repository for this task**. Source assignments come from
   that checkout's tracked source paths; a product-specific directory map or KVM
   guide is not injected into a repository-review prompt.
3. Set an exact model, logical worker count, transport, and elapsed-time ceiling.
   Saving settings does not start a run. Starting the GUI fleet queues one job
   per worker, up to 128 jobs; 77 is a supported worker count.
   Use **Source focus** to select up to sixteen repository-relative paths and
   **Pass seed** to rotate deterministic assignments between bounded passes.
   Source review requires Codex CLI; the API adapter has no local file tools.
4. Read the active, queued, finished, no-finding, candidate, and failure counts.
   **Stop fleet** requests cancellation. Reopening the page reconnects to the
   active campaign or displays its persisted result counts.
5. Inspect any returned candidate independently. The current repository lane
   accepts claimed High/Critical candidates only, checks that a source anchor
   exists, and permits an explicit `no_finding` result. It does not manufacture a
   PoC, establish a private-report duplicate status, or automatically submit a
   report.

| Control | Current behavior |
| --- | --- |
| Task context | Objective, task label and repository are saved with the campaign; later GUI selections do not redirect running workers |
| Concurrency | Logical workers and concurrent processes are separate; adaptive CPU/memory admission may run fewer processes than queued jobs |
| Duration | At most one hour; the GUI default is 30 minutes |
| Codex CLI | Uses the signed-in CLI and its ChatGPT plan; API dollar estimates are unavailable for plan usage |
| OpenAI API | Requires verified input/output prices, per-request dollar reservations, and a campaign budget of at most $20 |
| Shared memory | Campaign-scoped encrypted peer hypotheses and negative results, opaque identifiers and keyed 192-dimensional vectors in LanceDB; peer agreement remains unverified |
| Source integrity | Clean tracked checkout and fixed commit required; drift checks before and after each request stop admission and hold affected results as inconclusive |
| Review receipts | Encrypted assignment manifest, token counts, unresolved questions, model-reported paths and separately observed simple-read command paths; inspect with **Review receipts** |
| Follow-up planning | **Gaps / next pass** separates missing model reports from missing command observations by directory; select a gap to prepare a revision-checked pass without starting it |
| Admission integrity | A transaction prevents overlapping running campaigns; leases outlast the campaign to avoid reassigning a slow job |
| Publication | Code/docs/tests pass the public-path guard; credentials, databases, receipts and runtime workspaces stay local |

The task snapshot is not a filesystem snapshot. Keep the target checkout stable
during a run. Read-only CLI execution and prompt instructions do not replace
separate operating-system, tool, network, and repository-access controls.
Observed command paths establish neither complete file reads nor semantic
coverage. Untracked files and changes reverted between checks are outside the
tracked-source drift checks. An insufficient review is `inconclusive`, rather
than a negative security finding. Assignments retain all eligible paths in the
encrypted manifest; oversized prompt hints explicitly report omitted paths.
The gap planner checks the original repository and clean revision again before
setting a new source focus, incrementing the pass seed, and adding bounded path
hints. Missing records do not establish unread code or a vulnerability. Prior
worker questions are displayed as unverified text and are not instructions.

**Observed run, 22 December 2026:** a GitLab source-review campaign completed 77
real jobs with 77 model attempts, zero worker failures, and zero supported
High/Critical candidates. Elapsed campaign time was 320.8 seconds. This is an
operational observation from one bounded source pass, not a detection benchmark
or a claim that GitLab is free of vulnerabilities. The technical paper below
separates this run from synthetic tests and proposed experiments.

```bash
DAYBREAK_DATA_DIR=/path/to/local/runtime python3 -m unittest -v \
  swarm_coordination_regression orchestra_swarm_regression
python3 public_repo_guard.py
```

See [worker coordination](docs/worker-coordination.md) for memory recovery,
admission settings, storage limitations, and the source-review contract.

## KVMCTF Lab

The CustomTkinter workbench includes a **KVMCTF Lab** tab for an authorized
Google KVMCTF research workflow. It can verify the configured DigitalOcean and
OpenAI HTTP secrets, preview a non-GPU build node, provision that reviewed node
after an explicit billing confirmation, and generate a schema-validated
research plan through OpenAI.

The Operations footer distinguishes service configuration from proof of a KVM finding. An
online indicator means the OpenAI and DigitalOcean bindings are available to the app;
**Check connections** performs the live authentication test. The mission receipt deliberately
remains `defer` until `/dev/kvm`, the guest trigger, host impact, and upstream-mainline
reproduction are separately demonstrated. No credential, public IP, or private key is written
to that receipt.

After **Check connections**, **Run full preflight** produces
`/workspace/kvmctf-research/mission-preflight.json`. It reruns all 14 local scanner engines,
validates the saved plan and conservative mission receipt, resolves and hashes every declared
Linux source line, confirms the active analysis node, and records whether `/dev/kvm` is usable.
`workflow_ready` describes those operational prerequisites only. `submission_ready` remains
false until runtime guest reachability, host impact, and upstream-mainline reproduction have
separate evidence.

After a passing preflight, **Freeze evidence** writes the owner-only
`/workspace/kvmctf-research/evidence-manifest.json`. The manifest hashes the bounded research
plan, conservative mission receipt, and preflight into a deterministic artifact-set digest. It
rejects symbolic links, missing files, paths outside the research directory, and oversized
artifacts. A frozen manifest proves artifact integrity only: it retains `submission_ready=false`
and `policy_decision=defer` until the runtime gates are independently satisfied.
**Verify evidence** re-hashes every indexed artifact and writes the private
`evidence-verification.json` receipt. It fails closed on missing files, links, paths outside the
research root, duplicate records, size changes, digest changes, or a modified artifact-set hash.
This detects drift relative to the local manifest; it is not a digital signature and does not
prove authorship or exploitability.

The **Gradient Research Atlas** turns that plan into an operational review
surface. Every KVM subsystem is split into five independent edge classes:
state transitions, lifetime, concurrency, validation asymmetry, and error
unwinding. This makes progress granular instead of treating an entire subsystem
as one checkbox. In the Atlas, the combined gradient is deliberately semantic:

- horizontal movement is hypothesis closure (resolved or explicitly accepted);
- vertical movement is evidence completeness (identity, summary, owner, decision
  notes, and a hashed test receipt);
- height can be switched independently to reading progress, evidence, usage, or
  repetition, while unknown hypotheses remain visually marked as uncertain.

Negative results count as useful work when they include the exact kernel
revision, configuration, input or harness, outcome, and artifact hashes. The
Atlas does not convert visual prominence into a vulnerability claim.

The **Pressure** layer is intentionally inverted: tall, warm records are the
ones missing runtime proof, not the ones presumed most severe. The inspector
shows the highest-priority bounded experiment needed to reduce that pressure.
Orchestra handoffs preserve this queue, so fluent model output cannot silently
become evidence.

The **Paths** layer turns individual hypotheses into a directed,
dual-intelligence attack graph. Blocks are falsifiable gates rather than
confirmed vulnerabilities. Warmth is missing proof, while height is
**uncertainty-collapse leverage**: a tall gate is worth testing first because a
negative result retires more downstream reasoning. Violet wires carry model
inference and mint wires carry independently recorded human proof; dashed
channels are weak. Selecting a gate exposes both channels, its leverage, and
the next bounded experiment without blending model confidence into evidence.
Ideas can be chained with typed `enables`, `fork`, and `falsifies` links.
**Fork idea** preserves the parent and creates an evidence-empty alternative;
**Capture PoC** opens the evidence dialog directly in PoC mode; the same
workflow also distinguishes reproduction, runtime-proof, and crash-evidence
receipts instead of flattening them into generic notes.
Verified PoCs appear as mint satellite diamonds, while unhashed experiments
remain cyan. A falsifying edge is allowed to collapse downstream reasoning but
never deletes the underlying records or receipts.

The adjacent **Vector Workbench** narrows a promising source path through six
evidence gates: guest reachability, the closest control, trigger construction,
host signal, upstream-mainline reproduction, and a final decision. Candidate
source, proof ladders, controls, and receipts are stored in the local encrypted
vault. **Open Candidate Atlas** loads those records when available; the public
repository contains no built-in candidate or claim of vulnerability.

Configure these as Codex Cloud HTTP secrets, each limited to its named domain:

- `DIGITAL_OCEAN_PAT` → `api.digitalocean.com`
- `OPENAI_API_KEY` → `api.openai.com`

AWS uses Signature Version 4, so a proxy-substituted HTTP secret is not enough:
the client must possess signing credentials locally. Daybreak's centralized
Credentials dialog accepts an access-key ID, secret, optional session token,
and region as one AES-GCM encrypted record. Prefer short-lived IAM Identity
Center or STS credentials, never the root user. **Check connections** calls
only STS `GetCallerIdentity`; AWS resource creation is intentionally absent
until identity, cost, and testing-policy boundaries have been reviewed.

For KVM work, use only an EC2 instance with AWS's documented nested-
virtualization feature enabled and treat that customer instance as the complete
testing boundary. Instance selection, quotas, price, and lifecycle limits are
checked against live AWS metadata before each bounded launch. Do not target
Nitro or AWS's underlying virtualization layer, and do not run unbounded
resource-exhaustion experiments. Lab workflows and prior receipts remain in
the local encrypted vault.

Daybreak uses explicit SigV4 over the shared `httpx` transport rather than
Boto3. Supported local-process variables are `AWS_ACCESS_KEY_ID`,
`AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, and `AWS_REGION`. Prefer the GUI's
**Settings → Service credentials → AWS Identity** fields because they encrypt
the complete temporary credential set in the local vault. A least-authority
Identity Center permission set should allow read-only EC2 discovery plus
tag-constrained `RunInstances`, lifecycle actions, and `CreateTags` only for
Daybreak-owned instances; do not use the root user or an unrestricted IAM key.
Review the private policy template, region, instance-type allowlist, quotas,
and promotional-credit eligibility in your account before attaching a
permission set.

The same credentials hub includes read-only HackerOne and Bugcrowd connectors.
HackerOne uses `HACKERONE_API_IDENTIFIER` and `HACKERONE_API_TOKEN`; Bugcrowd
uses `BUGCROWD_API_TOKEN`. The Scope Desk reads visible programs and open work,
normalizes only bounded summaries, and stores its latest snapshot as an
AES-GCM-encrypted SQLite row. It cannot submit reports, mutate programs, clone
repositories, or begin testing. Bugcrowd API availability depends on the API
access granted to the account and fails visibly when the submissions resource
is not exposed.

Local secrets and application state are consolidated in
`daybreak-vault.sqlite3`. SQLite supplies transactions and indexing; every
payload is independently AES-GCM encrypted with its logical record key as AAD.
Legacy encrypted JSON credentials and the older provider database are imported
on first use without deleting their source files. Generic JSON evidence can be
imported with `SecureVault.import_json()`; the original remains untouched so
the operator can verify migration before any cleanup.

Reusable Python lab workflows can be imported into the same encrypted vault:

```bash
python workflow_catalog.py import /path/to/local/workflow.py --mission local-lab \
  --title "Lab workflow" --purpose "Bounded local lab control" \
  --runtime local --tag lab
python workflow_catalog.py search "lab workflow" --mission local-lab
```

Orchestra also has **Workflow Catalog** beside reusable harness specs. It can
import a `.py` reference, search one mission, inspect metadata, and display
source explicitly by ID.

Use another mission slug and `--runtime docker` for Docker-based workflows.
The exact SQLite vector index contains only opaque IDs and keyed vectors;
source, titles, tags, and review status stay AES-GCM encrypted in the vault.
LanceDB can be enabled with `DAYBREAK_WORKFLOW_LANCE=1` when its native
backend is healthy; it is an optional accelerator with the same opaque schema.
`list` and `get ID`
return metadata; `get ID --source` explicitly prints source to the terminal.
Imports preserve the original file, reject symlinks and malformed Python, and
deduplicate identical source, runtime, and contract within a mission. `--parent-id` links revised
versions. An optional `--contract contract.json` stores bounded capability,
parameter, matched-control, evidence, stop-condition, runtime, and cost fields
alongside each version; changing the contract creates a new version. The
template planner can retrieve reference metadata, but catalog
entries are **reference-only**. Importing or retrieving one never authorizes
or executes it; execution remains in the code-owned reviewed runner registry.
If the vector backend is unavailable, search falls back to the encrypted
catalog. `rebuild` recreates the index without exposing plaintext to LanceDB.

HTML reports use `nh3.escape` for dynamic text and allowlist CSS classes.
The desktop uses Tk plain-text widgets, so it preserves text and filters
control characters instead of applying an HTML sanitizer to Python or logs.

The DigitalOcean node installs kernel build and analysis prerequisites. Standard
Droplets do not guarantee nested virtualization, so the tab treats them as
build/analysis nodes. Run local exploit validation only on an operator-owned KVM
host or in the official KVMCTF guest during a reserved slot.

Droplet creation is never automatic. The GUI displays the complete non-secret
request and asks for confirmation immediately before the billable API call. A
DigitalOcean SSH key ID is required; **Check connections** authenticates both
services, inventories active nodes, and selects an existing `daybreak…` key for
the reviewed request without displaying any private key material.

## Production hardening ideas

For a stronger production system, add repository-aware symbol/call-graph context, deterministic static-analysis adapters (Semgrep/CodeQL/etc.), patch application in a disposable worktree, unit-test execution in a sandbox, and a final diff re-scan before any human-approved merge.

## Technical paper

### Daybreak: task-specific security-review fleets with explicit evidence gates

**Document type:** technical design and evaluation note, not a peer-reviewed
publication. **Date:** 22 December 2026. **Implementation baseline:**
[commit 1e0b474](https://github.com/ornab74/daybreak_security_scanner/commit/1e0b4749c9837339596fe37342a47bf0d3456a57).
Implementation descriptions, conceptual equations, measured observations, and
unimplemented proposals are identified separately below. No claim of worldwide
novelty, complete vulnerability coverage, quantum speedup, or detection accuracy
is established by this note.

#### Abstract

Daybreak organizes security review around a distinction between observations,
model hypotheses, controlled validation, and accountable decisions. A local
desktop joins deterministic scanning, dependency evidence, source review,
visualization, bounded agent concurrency, encrypted records, and publication
controls. The agent fleet derives each worker's prompt from the current GUI
task and repository rather than a fixed research subject. Scheduling and
similarity heuristics allocate attention; they cannot establish vulnerability
truth. A 77-job source-review run demonstrates operational completion with no
supported High/Critical candidate. Synthetic regressions exercise coordination
and failure handling separately. We describe the implemented mechanisms,
explicit limits, a consolidated feature and idea inventory, and falsifiable
experiments for future work.

#### 1. Problem, scope, and related work

More generated text does not necessarily produce more independently supported
security evidence. Reviews can repeat the same hypothesis, omit an upstream
guard, confuse an existing test with an executed reproduction, or let a changed
GUI selection redirect an ongoing investigation. Daybreak addresses the
organization and control of this work; it does not eliminate these failure modes.

The [HumanEval study](https://arxiv.org/abs/2107.03374) evaluates code synthesis,
whereas [SWE-bench](https://arxiv.org/abs/2310.06770) evaluates repository-level
issue resolution. Neither is a security-detection result for this application.
[ReAct](https://arxiv.org/abs/2210.03629) studies tool-interactive model workflows;
Daybreak adds its own application-specific records and admission controls, without
claiming those papers validate this implementation. The
[NIST generative-AI profile](https://doi.org/10.6028/NIST.AI.600-1) provides
broader risk-management context, not a product certification.

The relevant scope is authorized software review and defensive engineering.
Source review, reproduction proposals, executed tests, and report submission
remain different operations. The system does not require cryptanalytic research
or weakening cryptographic protections.

#### 2. Consolidated feature inventory

“Implemented” below means a code path exists, not that every feature has been
independently validated on every platform or provider. Optional capabilities
depend on installed modules, credentials, provider access, and approved scope.
The earlier README sections retain the individual 90-item Studio checklist
and 20-item Muse inventory; this table groups those controls by function.

| Feature family | Existing mechanisms | Interpretation or dependency |
| --- | --- | --- |
| Unified desktop | Operations, BountySubmission, Atlas, Budget, Context, Capture, Orchestra, Past Orchestra, Muse, Infinity Loop, Chronicle, Reports, Settings | Thirteen coordinated views; an open view does not start a model or lab run |
| Local scanner | Fourteen pattern/evidence engines, bounded discovery, source snippets, severity/confidence filtering, stable fingerprints and suppression baselines | Triage evidence, not proof of exploitability |
| CLI and TUI | Engine selection, CI exit gates, rescans, search, sorting, keyboard navigation and JSON/SARIF/HTML/text output | Report-output labels resolve to encrypted artifacts |
| Deep source review | Numbered bounded snapshots, exact evidence spans, layered review, candidate one-file diffs and separate diff verification | A verifier's agreement does not substitute for tests |
| Dependency intelligence | Multi-ecosystem manifests and lockfiles, package identity, current advisory evidence and exact-versus-range distinction | Applicability depends on actual installed/deployed state |
| Forecast derivatives | Temporal risk curve, control-adjusted risk gap, epistemic ledger, scenario stress tests and early-warning watches | Schema-checked planning outputs, not future-CVE predictions |
| Locality mechanics | Duplicate repulsion, contradiction retention, bounded charge, cross-locality coupling, diversity entropy and downgrade gates | Calibration/scheduling heuristics, not exploit probabilities |
| Agent fleet | Editable task objective, repository selector, tracked-path assignments, exact model choice, 1–128 logical workers and explicit no-finding outcomes | GUI context is captured per campaign |
| Runtime controls | Adaptive admission, process ceiling, job/time limits, API reservations, provider cooldown, long leases, transactional single-campaign admission and Stop | Logical worker count is not simultaneous process count |
| Shared agent memory | Encrypted accepted peer hypotheses, campaign-isolated LanceDB index, opaque IDs, keyed 192-dimensional vectors and role/cell preferences | Retrieval supplies untrusted references; similarity structure remains visible in the index |
| Orchestra | Scout/Challenger exchanges, bounded turns, streamed lifecycle events, feedback, checkpoints and archived configuration | Feedback can tune exploration; model agreement remains unverified |
| Deterministic conductor | Mode narrowing, evidence-packet compression, proof-gap resume, exact checkpoint IDs and hashed receipts | A model cannot grant itself a proof state or execution authority |
| Atlas and Paths | Terrain views, coverage, gradients, selection, budgets, evidence graphs, contradictions, provenance and completeness views | Visual structure exposes records; height/color do not establish truth |
| Context, Budget and Capture | File/section navigation, cached excerpts, reading progress, token plans, evidence links, observations and receipt references | Estimates and saved assertions retain their provenance |
| Muse | Local documentation planning, profile comparisons, file pin/check operations, manifests, review receipts and handoffs | Offline review helpers; similarity is not security evidence |
| Infinity Loop and Chronicle | Bounded reading sessions, continuation decisions, trend charts, milestones, revision comparison and replay | Saved history preserves decisions, including negative outcomes |
| Bounty workspace | Engagements, explicit scopes, GitHub/GitLab repository intake, run surfaces, drafts, report library and read-only platform synchronization | A linked repository is not blanket authorization or guaranteed bounty eligibility |
| Reports and receipts | Evidence indexes, encrypted exports, approval handoffs, source references and content hashes | A hash does not prove that a test passed |
| Providers and transport | API profiles, exact model IDs, CLI transport, bounded requests, endpoint checks and explicit failure handling | Provider availability, data retention, and plan limits are external dependencies |
| Vault and workflow catalog | Authenticated record encryption, owner-only local storage, optional keyring, non-destructive migration, catalog references and private-module loading | A locally available key does not protect against compromise of that same OS account |
| Optional lab interfaces | Capability-gated planning, provider readiness, resource metadata, reviewed runners and validation queues | Public adapters are not bundled private workflows or evidence of a successful lab test |
| Publication and packaging | Approved-path manifest, staged/outgoing-content guard, ignored runtime artifacts and desktop build workflow | These checks do not replace credential rotation after an actual exposure |

The fourteen local engine families are secrets, high-entropy tokens, injection,
command construction, filesystem/archive paths, deserialization, established
cryptographic-usage checks, TLS configuration, authentication/session patterns,
outbound destinations, browser HTML sinks, infrastructure configuration, CI/CD,
and supply-chain hygiene. Their implementations recognize reviewable patterns;
they are not fourteen independent exploit validators.

#### 3. Architecture and trust boundaries

~~~mermaid
flowchart TD
    A[Selected GUI task and repository] --> B[Campaign configuration]
    B --> C[Resource and transport admission]
    C --> D[Read-only worker assignments]
    D --> E[Structured output handling]
    E --> F[No supported finding]
    E --> G[Claimed candidate]
    G --> H[Source-anchor and field checks]
    H --> I[Unverified review queue]
    F --> J[Encrypted records and persisted counts]
    I --> J
    I --> K[Separate authorized validation and human review]
    K --> L[Report decision with evidence]
    J --> M[GUI history and local receipts]
~~~

The controller owns admission and saved state. Models supply untrusted
observations and proposals. Source comments, imported documents, and peer
records cannot authorize resource creation, approve a report, or establish
that a proof obligation is satisfied. Prompt labels help communicate this
boundary; they are not a formal prompt-injection defense.

The public repository contains reusable software and synthetic tests. Account
credentials, runtime databases, private workflows, candidate artifacts, and
campaign receipts remain outside the published source tree. That boundary is
enforced at publication time by checks on indexed and outgoing Git content,
with the limits described in [the guard documentation](docs/public-repo-guard.md).

#### 4. Mathematical description of implemented mechanisms

The equations in this section describe existing policies or their conceptual
objectives. They are not new cryptographic constructions, optimality proofs,
or validated statistical models of vulnerability.

**4.1 Task-specific prompt construction.** Let the admitted task be:

$$
\mathcal{T}=(g,r,v,\sigma,\mathcal{E},b),
\qquad
p_i=\operatorname{render}(\mathcal{T},a_i,\rho_i,\mathcal{M}_i).
$$

Here $g$ is the GUI objective, $r$ the repository, $v$ the initial revision,
$\sigma$ the severity policy, $\mathcal{E}$ the required evidence, and $b$ the
execution limits. Worker $i$ receives source assignment $a_i$, reviewer role
$\rho_i$, and bounded peer references $\mathcal{M}_i$. In the current repository
lane, $\sigma=\{\mathrm{High},\mathrm{Critical}\}$.

The implementation saves the objective, task label and selected path in the
campaign configuration and constructs revision/path hints at run admission.
That freezes GUI choices, not the underlying filesystem. It does not create a
content-addressed checkout or prevent external edits during execution.

**4.2 Adaptive process admission.** For the GUI's adaptive path:

$$
P=\min\left(
N,\ P_{\mathrm{configured}},
\max(1,2C_{\mathrm{effective}}),
\max\left(1,\left\lfloor
\frac{M_{\mathrm{available}}-M_{\mathrm{reserve}}}{M_{\mathrm{worker}}}
\right\rfloor\right)
\right).
$$

$N$ is logical capacity; $P$ is simultaneous process admission. The current
heuristic reserves 1 GiB and estimates 512 MiB per process. CPU and memory
availability include applicable cgroup limits. The CPU quota is rounded to
an effective integer CPU count before this calculation. These are admission
estimates, not enforced per-process memory limits. Disabling adaptation permits
the configured ceiling without these CPU/memory reductions.

**4.3 Stable branch identity.** A job ordinal $j$ maps to logical slot:

$$
i=j\bmod N,\qquad
c=\min(8,\lceil N/16\rceil),\qquad
w=\lceil N/c\rceil.
$$

Cell and lane follow:

$$
\operatorname{cell}(i)=1+\min(c-1,\lfloor i/w\rfloor),
\qquad
\operatorname{lane}(i)=1+(i\bmod w).
$$

At 128 workers this yields eight cells of sixteen. Other counts can have a
partially occupied final cell. Reusing $j\bmod N$ preserves branch identities
across later job waves; the GUI currently queues one job per logical worker.

**4.4 API reservation estimates.** Before an API request, the fleet estimates:

$$
\widehat{c}_i=
\frac{
\max(R,\lfloor |p_i|/4\rfloor)\,u_{\mathrm{in}}
+O_{\mathrm{cap}}\,u_{\mathrm{out}}
}{10^6},
\qquad
\sum_{i\in\mathrm{admitted}}\widehat{c}_i\le B.
$$

$R$ is the input reserve, $|p_i|$ prompt length in characters,
$O_{\mathrm{cap}}$ the requested output cap, and $u$ the verified price per
million tokens. The admission rule operates on estimated reservations.
Character-to-token conversion is a heuristic, so this is not a mathematical
guarantee about the provider's final invoice. CLI plan runs do not use API
dollar estimates; they are bounded by queued requests, elapsed time, process
admission and provider/plan limits. The CLI adapter's output-token parameter
is not currently an independently enforced CLI token ceiling.

**4.5 Candidate deduplication.** Let $f(h)$ identify a normalized combination
of mechanism, source anchor, trigger and novelty key, and let $F$ be the stored
fingerprints. An exact match is a duplicate. Otherwise, signed feature hashing produces a normalized
192-dimensional candidate vector, compared using:

$$
s(h_i,h_j)=\bar v_i^\mathsf{T}\bar v_j,
\qquad
\operatorname{duplicate}(h_i)=
\left[f(h_i)\in F\right]\lor
\left[\max_j s(h_i,h_j)\ge\theta\right].
$$

The default similarity threshold is $\theta=0.88$, with configuration bounded
to $[0.70,0.99]$. This is text/feature deduplication: semantic equivalence,
different mechanisms with similar wording, and private-report duplicates are
not resolved by this equation.

Shared-memory retrieval is a separate index. It uses keyed token features and
opaque identifiers, with encrypted authoritative records. Retrieval prefers
other cells and distinct roles, normally returning at most four references.
The candidate vectors and shared-memory vectors should not be conflated.
Vectors in the LanceDB index expose similarity structure; they are not
encrypted payloads or a complete privacy guarantee.

**4.6 Diversity and lineage diagnostics.** A normalized distribution over
$d$ configured locality categories has, omitting zero-mass terms:

$$
H(p)=-\frac{\sum_{k=1}^{d}p_k\log p_k}{\log d},
\qquad d>1.
$$

The locality surface uses such diversity information for bounded calibration
and scheduling. The [earlier mechanics section](#entropy-bounded-prospective-risk-mechanics)
documents the actual charge, contradiction, coupling and downgrade formulas.
Neither high entropy nor agreement creates evidence.

For nonnegative lineage weights, the controller also implements the
concentration diagnostic:

$$
n_{\mathrm{eff}}=
\frac{(\sum_i w_i)^2}{\sum_i w_i^2},
$$

with zero returned when no positive weights exist. This summarizes weight
concentration. It does not prove that source lineages, models or experiments
are independent, and should not be read as a calibrated sample size for
vulnerability confidence.

**4.7 Evidence packet compression.** Let $U$ be the proof obligations and
$U_{\mathrm{met}}\subseteq U$ those already marked met by the workflow.
Let $O_e\subseteq U$ be the obligations associated with evidence item $e$,
$t_e$ its token estimate, and $E_m$ the mandatory contradictions/negative
results. The conceptual packet objective is:

$$
\min_{S\subseteq E}\sum_{e\in S}t_e
\quad\text{subject to}\quad
U_{\mathrm{met}}\subseteq\bigcup_{e\in S}O_e,\quad
E_m\subseteq S,\quad
\sum_{e\in S}t_e\le B_{\mathrm{context}}.
$$

Here $B_{\mathrm{context}}$ is the evidence allowance after other packet content.
The implementation uses bounded greedy selection; it does not solve this
optimization globally or claim a new algorithmic guarantee. If mandatory
records exceed the cap, or supported coverage is missing, the packet is
blocked rather than labelled complete. Compression cannot turn an unknown or
contradicted obligation into a met obligation.

**4.8 Evidence-gated reporting policy.** A useful policy-level conjunction is:

$$
G_{\mathrm{report}}=
G_{\mathrm{source}}\land
G_{\mathrm{reachability}}\land
G_{\mathrm{control}}\land
G_{\mathrm{reproduction}}\land
G_{\mathrm{negative\ control}}\land
G_{\mathrm{provenance}}\land
G_{\mathrm{review}}.
$$

This expresses the desired evidence contract, not an assertion that the GUI
automatically proves every term. Different workspaces implement different
parts. The source-only fleet checks structure and source-anchor existence;
it cannot grant reproduction, novelty, authorization, or final human approval.
A no-finding response is a valid completed job, not proof that all possible
defects were examined.

#### 5. Evaluation: observations versus benchmarks

The following observations concern the implementation baseline above. Private
database files, keys, campaign identifiers and receipts are not embedded here.
The operational receipt remains in the local encrypted vault.

| Evaluation | Configuration | Observed result | What it establishes |
| --- | --- | --- | --- |
| Deterministic regressions | Coordination and Orchestra suites, synthetic inputs | 25 tests passed | Tested contracts held in the selected runtime; not detector precision or recall |
| Offline GUI campaign | 77 jobs, four concurrent workers, synthetic provider, one deliberate provider failure | 77 provider calls; one accepted synthetic candidate, 75 duplicate results, one handled failure | GUI lifecycle, duplicate handling and terminal-state behavior; no real vulnerability |
| Real source-review campaign | GitLab revision 23770f0923c3612d921852d1c1010c0695ca376a; gpt-6-sol; Codex CLI; 77 jobs; adaptive admission up to ten processes | 77 model attempts; 77 no-finding results; zero worker failures; zero supported High/Critical candidates; 320.8 seconds elapsed | Bounded operational completion at one repository revision |
| Publication checks | Indexed source/docs/tests and outgoing content; separate credential/runtime checks | Checks passed for the published change | No checked credential/database artifact was detected; not a universal secret-detection guarantee |

The observed operational completion rate for the real run is:

$$
\widehat{\lambda}=
\frac{N_{\mathrm{terminal}}}{\Delta t}
=\frac{77}{320.8}
\approx0.240\ \mathrm{jobs/second}.
$$

This rate measures job completion, not security insight. No serial baseline,
randomized comparison, repeated-run confidence interval, independent coverage
audit, false-positive rate, or recall estimate was measured. In particular:

$$
N_{\mathrm{supported}}=0
\quad\not\Rightarrow\quad
N_{\mathrm{vulnerabilities}}=0.
$$

The run was configured for source-only review. No executed reproduction,
independent coverage audit, or candidate duplicate determination was recorded.
No candidate survived to that stage. Existing SQLite connection ResourceWarnings appeared
during some regression runs; the tests passed, but those warnings remain a
maintenance issue rather than evidence of resource-leak freedom.

**Implementation follow-up, 22 December 2026.** Scoped balanced assignments,
tracked-source drift checks, encrypted review receipts and campaign-local
negative-result sharing were subsequently added. The expanded 35-test suite
passed, as did another offline 77-job GUI check. Bounty workspace connections
now close explicitly; the latest suite emitted no connection ResourceWarnings,
which does not establish universal resource-leak freedom.

A second real 77-job GitLab pass focused on AI, CI and bulk imports at the same
revision. All 77 attempts returned no supported finding, with zero worker
failures, in 314.401 seconds of campaign wall time. Its manifest contained 767
eligible files. Receipts recorded 63 distinct conservative command paths, of
which 34 belonged to that inventory, and 1,062 model-reported paths including
related callers outside it. These sets have different provenance. The command
parser intentionally misses complex shell reads; neither count establishes
semantic coverage. There was no supported High/Critical candidate, executed
PoC, or novelty determination. This follow-up is an operational observation,
with no controlled evidence that the changes improve vulnerability discovery.

#### 6. Existing experimental agenda

The fifteen directions in [EXPERIMENTS.md](EXPERIMENTS.md) remain proposals.
Listing an idea or displaying it in the CLI does not make it a production
engine. The table gives a concrete evaluation direction for each.

| Existing idea | Proposed evaluation target |
| --- | --- |
| Counterfactual Guard Mining | Labeled sibling handlers with deliberately present/absent application guards |
| Trust-Boundary Tomography | Agreement with manually reviewed input-to-authority diagrams |
| Exploit Preconditions Lattice | Correct enumeration of application-access prerequisites in controlled fixtures |
| Invariant Drift Radar | Detection of seeded policy divergence with safe-refactor negative controls |
| Negative-Space Diffing | Removed controls distinguished from equivalent renamed implementations |
| Attacker Budget Scoring | Agreement with measured costs in authorized fixture environments |
| Privilege Half-Life | Measured delay between operation completion and authority revocation |
| Dormant Route Awakening | Correct reachability labels across bounded feature/configuration matrices |
| Secret Lineage Graph | Synthetic credential propagation and cleanup visibility, without publishing real credentials |
| Configuration Contradiction Solver | Known application/proxy/deployment conflicts in a labeled corpus |
| Dependency Capability Delta | Reviewed capability changes in pinned upgrade pairs |
| Semantic Security Checksums | Stable descriptions across equivalent guards and sensitivity to policy changes |
| Remediation Blast-Radius Forecast | Predicted affected callers compared with actual regression outcomes |
| Security Debt Interest | Retrospective agreement with documented surface growth, not invented future incidents |
| Patch Immune System | Controlled application-invariant mutants with known safe/unsafe labels |

The five forecast derivatives—Temporal Risk Curve, Control-Adjusted Risk Gap,
Epistemic Ledger, Scenario Stress Test, and Early-Warning Watch System—already
have prototype output/schema support. Their predictive usefulness has not been
established merely by validating that schema. They require longitudinal
evaluation with deployment context and held-out observations.

#### 7. Additional proposals and falsifiable experiments

These additions describe research proposals and their evaluation criteria.
A and B now have partial implementations noted below; the remaining directions
are proposals. Their effectiveness and novelty relative to external literature
have not been established.

**A. Observed-coverage contracts.** Record bounded tool-observation receipts for
actual source reads, separate from assigned path hints and model-reported
coverage. Compare:

$$
C_{\mathrm{files}}=
\frac{|F_{\mathrm{observed}}\cap F_{\mathrm{eligible}}|}
{|F_{\mathrm{eligible}}|}.
$$

This would measure file observation, not path completeness or security coverage.
An empty eligible-file set should produce “unavailable,” not perfect coverage.
Test it against instrumented fixture repositories. Reject the proposal if
reported coverage diverges from the instrumented reads or increases sensitive
data exposure. The follow-up implements conservative successful-command path
observations and keeps model-reported paths separate. It does not instrument
every read or establish complete file coverage; the proposed instrumented
comparison remains future work.

**B. A revision-aware negative-result ledger.** The follow-up publishes bounded
no-finding summaries and paths to campaign-local peer memory and stores revision
and unresolved questions in encrypted receipts. A future controller could
retrieve negative results across campaigns with
the checked revision, inspected guard and unresolved questions attached.
Evaluate repeated-work reduction and the ability to reconsider a changed
guard. Prior negative results must not suppress investigation after relevant
source or configuration changes.

**C. Evidence-lineage audits.** Expose when multiple model statements depend on
the same source excerpt, receipt, or test run. In fixtures, duplicate one
underlying observation across many reviewers and check that the UI still shows
one evidence lineage. Success means fewer false corroboration claims; a larger
agreement count alone is not a success metric.

**D. Counterfactual application-control fixtures.** Build small authorized
repositories containing paired correct/incorrect tenancy and authorization
controls, with independently written tests. Evaluate precision and recall on
held-out fixtures, separating source-only proposals from executed validation.
Do not generalize these fixture results to arbitrary production systems.

**E. Virtual-time workflow replay.** Replay recorded controller events using
logical timestamps:

$$
\tau_{k+1}=\tau_k+\Delta_k,\qquad \Delta_k\ge0.
$$

Use deterministic provider stubs to reproduce stop requests, expired contexts,
rate limits, GUI reselection and late worker results. Compare event ordering and
state transitions with expected traces. This is a simulation proposal; advancing
logical time does not accelerate inference, observe future vulnerabilities, or
provide a physical “hypertime” capability.

**F. Token-aware admission and hard CLI output limits.** Replace approximate
API input counts with tokenizer-aware accounting where supported, expose
reservation error, and investigate transport-enforced CLI output ceilings.
Measure estimate error, cancellation delay and budget overshoot under documented
provider behavior. Display unavailable measurements explicitly rather than
inventing a dollar value for plan usage.

**G. Revision-bound validation manifests.** Bind selected source identities,
relevant configuration and validation receipts to an explicit manifest.
Invalidate stale proof states when relevant inputs change. Test by changing a
guard or configuration between review and validation; the prior proof state
should be rejected. This would strengthen the current GUI task snapshot,
which does not freeze the working tree.

**H. Resource/role ablation studies.** Compare fixed worker-role configurations,
shared-memory settings and admission ceilings under equal task and usage
budgets. For measured serial and parallel durations:

$$
S_P=\frac{t_1}{t_P},\qquad
E_P=\frac{S_P}{P}.
$$

These are evaluation definitions, not measured Daybreak speedups. Report
quality, duplicate rate, failure/cancellation rate, wall time, memory and
independent reviewer effort together. A faster run that repeats weak claims
is not automatically an improvement.

Promotion of any proposal requires a versioned corpus, known negative cases,
reproducible measurements, bounded resource use, explicit limitations and a
clear explanation of what the feature does not establish.

#### 8. Reproducibility and limits

Use the tested baseline for the reported observations. Install its dependencies,
choose a writable local runtime directory, and run:

~~~bash
export DAYBREAK_DATA_DIR=/path/to/local/runtime
python3 -m unittest -v swarm_coordination_regression orchestra_swarm_regression
python3 main.py --studio --poc-fleet
python3 public_repo_guard.py
~~~

The documented observations used the installed GUI virtual environment with
Python 3.13 on the selected Linux computer. Running the deterministic suites
does not make model requests. Repeating the real campaign requires the same
source revision, explicit authorization, provider/model access and recorded
settings, and still does not guarantee the same model output.

Important remaining limits include incomplete source coverage, instruction
injection, model and role correlation, feature-hash approximation, mutable
working trees, provider variability, plan/rate limits, estimated resource
admission, incomplete tool-level confinement, private duplicate uncertainty and
the distinction between encryption at rest and compromise of the local account.
A declared scope, opaque identifier, receipt hash or model verdict does not
resolve these limits by itself.

#### 9. Conclusion

Daybreak provides a concrete environment for organizing security evidence and
bounded review work. Its tested fleet can follow the active GUI task, complete
77 real jobs, preserve negative outcomes and keep model claims unverified.
The available observations support those operational statements, not a claim
of superior vulnerability discovery. The research agenda therefore centers on
measurable coverage, stronger provenance, honest resource accounting and
independently evaluated application-control fixtures.

#### References

1. Chen, M., et al. (2021). [Evaluating Large Language Models Trained on Code](https://arxiv.org/abs/2107.03374).
2. Jimenez, C. E., et al. (2024). [SWE-bench: Can Language Models Resolve Real-World GitHub Issues?](https://arxiv.org/abs/2310.06770). ICLR 2024.
3. Yao, S., et al. (2023). [ReAct: Synergizing Reasoning and Acting in Language Models](https://arxiv.org/abs/2210.03629). ICLR 2023.
4. NIST (2024). [Generative Artificial Intelligence Profile, NIST AI 600-1](https://doi.org/10.6028/NIST.AI.600-1).
5. Implementation references: [fleet controller](poc_fleet.py), [task prompts and path assignments](fleet_repository.py), [runtime admission](swarm_runtime.py), [shared memory](swarm_memory.py), [focus/resume controller](orchestra_swarm.py), [locality mechanics](entropy_surface.py), [vault](secure_store.py), [publication guard](public_repo_guard.py), [coordination regressions](swarm_coordination_regression.py), and [Orchestra regressions](orchestra_swarm_regression.py).
