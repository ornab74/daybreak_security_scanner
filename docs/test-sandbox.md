# Application test sandbox

Open **BountySubmission → Test Sandbox** in the unified Studio. This surface
plans and executes bounded application regressions; it does not assign finding
severity, approve candidates, submit reports, or provision cloud instances.

## Choose an execution backend

Execution currently requires a Linux/POSIX runner with file-lock support. The
planning interface remains available on other desktops.

| Backend | Requirement | Execution |
| --- | --- | --- |
| `local_gvisor` | Installed `runsc` and a prepared rootfs in the local runtime directory | Rootless systrap, no external networking, writable guest overlay |
| `local_docker` | Existing local Docker daemon and an installed digest-pinned image | Read-only container, no network, dropped capabilities, non-root user, resource limits |
| `aws_docker` | Existing AWS Docker host reachable through a trusted SSH alias | Same Docker plan through the existing host; no provisioning |
| `digitalocean_docker` | Existing DigitalOcean Docker host reachable through a trusted SSH alias | Same Docker plan through the existing host; no provisioning |

The cloud choices use your existing Docker/SSH configuration. Configure the
host's known-host trust and access separately, using `BatchMode yes` and
`StrictHostKeyChecking yes` in that alias's SSH configuration. Credentials are not copied into
the guest. A configured backend is not a tested connection: use **Runtime
status** first. Remote Docker execution requires a prepared application image;
the runner does not create an AWS instance or DigitalOcean droplet.
Docker images must include `/bin/sh` and GNU `/usr/bin/timeout`. Runtime status
also checks daemon support for memory, CPU and process limits; application
dependencies still need a separate preflight.

For gVisor, **Prepare Python rootfs** copies the installed Python runtime,
standard library, shell and required loader libraries into a dedicated local
directory. It does not copy your home directory or provider configuration.
**Import application image** uses an installed `crane` executable to resolve an
OCI image digest, export the image and perform bounded rootfs extraction.
Place a verified `crane` binary on PATH or in the runtime's `tools/crane`.
Imported archives reject escaping links and paths. Image startup commands are
not executed on the host.

## Build prompts and plans

1. In **POC Fleet**, select a clean local checkout and enter the current task.
2. In **Test Sandbox**, select the backend, prepared rootfs or digest-pinned
   image, and optionally a saved candidate.
3. **Generate task prompt** combines the selected objective, source revision,
   language markers, candidate evidence and required controls. It executes no
   commands. **Propose tests (Codex CLI)** requests an unexecuted proposal from
   the exact model selected in POC Fleet.
4. **Build plan** creates a runtime probe. Replace its cases with reviewed tests
   of the original application. Model proposals are never executed implicitly.
5. Use **Save reviewed plan** and **Load saved plan** for encrypted local plans.
   **Run reviewed plan** executes the displayed plan. **Stop** requests cancellation.

Loading a saved plan selects its repository for task prompts and clears source
scopes from a different repository. During an operation the plan and setup
controls are locked; **Stop** stays available and shows a stopping state until
the worker finishes. Output and receipts are read-only, with scrollbars for
long plans and results. Candidate choices refresh when you open this tab or
generate a prompt.

Plans declare a backend, checkout and commit, guest command argument arrays,
case names, test kind and execution limits. `source_paths` optionally selects
up to 64 tracked files or directories. `inputs` supplies bounded text files at
`/__daybreak__/inputs`; the copied source is at `/__daybreak__/source`.
Source snapshots exclude environment files, credential-key extensions and
databases. Tests that need omitted fixtures must use an explicitly prepared
application image and record that dependency. Checkout drift holds the result
as inconclusive.

Each ordinary case starts with a fresh guest filesystem. For gVisor,
`shared_runtime: true` keeps one isolated instance across the declared cases,
so an application can start its database and services before its controls run.
The instance is torn down at the end or on cancellation. Shared sessions are
currently available only for local gVisor.

## Evidence and interpretation

Use an authorized positive control, a denied negative control, and a probe for
the exact claimed resource. Do not mock the authorization or selection logic
being tested. Declare `test_kind` as `synthetic`, `source_contract`, or
`original_application`. Passing synthetic and source-contract checks produces
`test_only`, not a reproduced finding. Missing prerequisites, failed controls,
timeouts and setup failures are inconclusive.
A failed `preflight` stops the remaining cases before application execution.

A reviewed original-application suite may print one JSON line prefixed with
`DAYBREAK_TEST_RESULT=`. It must contain the bound `revision`,
`setup_complete: true`, `positive_control: "pass"`,
`negative_control: "pass"`, `same_resource: true`, and
`probe: "observed"` or `probe: "denied"`. A successful suite then records
`reported_reproduction` or `reported_rejection`. These are harness-reported
observations: independent review is still required, and finding approval and
severity remain unchanged. Exit-code-only plans use control exits of zero and
probe exits of zero (asserted observation) or ten (asserted rejection).

Receipts contain source and image provenance, input hashes, case exit codes,
bounded output, stop reasons, cleanup status and limitations. They are encrypted
in the local vault. Keep plans, reports, images, output and runtime databases
outside the public checkout.

## Limits

Docker resource flags require working daemon-side enforcement. This rootless
gVisor adapter uses `runsc do` and has **no hard cgroup memory or CPU quota**.
Execution is rejected unless the reviewed plan explicitly
sets `allow_cgroup_free: true`. Wall-time and output limits still apply; this
option does not manufacture a memory limit. Only one run may hold a runtime's
local execution lease at a time.

Image import does not prove that a packaged application's code matches the
selected checkout. Check the actual runtime version and relevant files before
interpreting a reproduction. Original applications can also require licenses,
services, migrations, feature flags and writable runtime directories; an image
or interpreter alone does not establish readiness.

The gVisor implementation follows its documented [rootless mode](https://gvisor.dev/docs/user_guide/rootless/).
Image preparation uses [crane](https://github.com/google/go-containerregistry/tree/main/cmd/crane).

Run the synthetic regression checks with:

```bash
python3 -m unittest -v sandbox_regression
```
