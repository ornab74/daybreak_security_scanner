# Daybreak program checkpoint — 2026-12-13

This checkpoint records the working state of Daybreak before the first AWS
bare-metal KVM lab launch. It is intentionally secret-free. Runtime credentials,
cloud account identifiers, private network identifiers, access tokens, local
vault keys, and raw provider responses are not part of this repository.

## Current outcome

Daybreak is now a unified native review application with eleven connected
workspaces:

1. Operations
2. Atlas
3. Budget
4. Context
5. Capture
6. Orchestra
7. Muse
8. Infinity Loop
9. Chronicle
10. Reports
11. Settings

The application combines deterministic local scanning, evidence management,
interactive gradient/path visualization, model-assisted review, bounded model
orchestration, cloud-lab planning, and encrypted local state.

## Verified capabilities

- Unified CustomTkinter interface launched from `main.py`.
- Smooth dark studio design with a single navigation and settings model.
- Atlas surfaces, typed path links, candidate nodes, proof satellites, and
  evidence-aware coloring.
- Streaming Orchestra transcripts with independent Scout and Challenger roles,
  adjustable thinking level, human feedback, and explicit continuation gates.
- Infinity Loop receipts, bounded turn controls, stop conditions, and live logs.
- OpenAI and DigitalOcean credentials stored through the encrypted local vault.
- AWS SigV4 authentication implemented directly over `httpx`; no `boto3`
  dependency is required.
- Read-only AWS STS authentication verified in `us-east-1`.
- AWS EC2 discovery verified for current Ubuntu images, the default VPC, and
  Intel bare-metal instance offerings. No billable AWS resource had been
  launched when this checkpoint was written.
- HackerOne reports/programs/scopes and Bugcrowd submissions have bounded,
  read-only connector foundations. Availability still depends on the user's
  platform grants.
- JSON project artifacts migrated non-destructively into encrypted SQLite.
- Self-scan and regression tests pass without a confirmed active finding.
- A bounded KVM VMX MSR-list baseline harness exists. It is a control experiment,
  not a vulnerability proof or submission-ready exploit.

## Security boundaries

- Work only on systems and programs for which the operator has authorization.
- KVMCTF hypotheses remain unvalidated until reproduced against the official
  target or a faithful authorized local reproduction.
- Daybreak does not equate a model suggestion, crash, warning, or static pattern
  with a vulnerability.
- Cloud nodes must have a hard lifetime, cost ceiling, restrictive networking,
  identifying tags, and a retained cleanup receipt.
- DigitalOcean security research requires prior written provider authorization.
- AWS testing is limited to customer-controlled EC2 guests. Do not target AWS,
  Nitro, the physical host, other tenants, or third-party resources.

## Runtime state that is intentionally excluded

The following are local/runtime material and must never be committed:

- `.env`, environment exports, API keys, session tokens, and private keys
- `.daybreak-runtime/` and `.daybreak-gui-home/`
- `*.sqlite`, `*.sqlite3`, WAL/SHM/journal files, and the vault master key
- provider credential envelopes and AWS credential/config directories
- project autosaves, generated evidence, raw API payloads, and temporary logs
- virtual environments, package caches, build output, and downloaded targets

See [Security and storage](security-and-storage.md) for the complete model.

## Immediate next milestone

The next bounded milestone is one automatically terminating Intel bare-metal EC2
node. The launch sequence is:

1. Resolve live region, AMI, subnet, security group, offering, permissions, and
   an upper-bound cost.
2. Run an EC2 `DryRun` with the exact launch parameters.
3. Present and retain a secret-free launch receipt.
4. Launch one node with no inbound ports and
   `InstanceInitiatedShutdownBehavior=terminate`.
5. Enforce a bootstrap watchdog and maximum runtime.
6. Run only the `/dev/kvm` preflight and matched linear baseline first.
7. Collect bounded console evidence, terminate, and verify terminal state.

The KVM workflow must stop if `/dev/kvm`, VMX, the expected kernel configuration,
or cleanup controls are missing.
