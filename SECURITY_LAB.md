# Daybreak Chromatic Security Lab

Daybreak's Security Lab is an **opt-in validation plane** beside the passive scanner. The normal
scanner remains non-executing. The lab exists to turn an authorized security candidate into
reproducible evidence without turning Daybreak into an external-target exploitation framework.

Use it only on repositories, fixtures, services, and infrastructure you own or are explicitly
authorized to assess.

## Evidence flow

```text
passive Daybreak finding
        |
        v
chromatic security surface
 L0 weakness family
 L1 trust boundary + sink
 L2 package/file
 L3 rule + symbol + invariant
        |
        v
explicit PoC validation job
 immutable OCI image + source digest + argv
        |
        v
security invariant contract
 runsc / network none / non-root / dropped caps /
 read-only source + root / bounded resources / finding binding
        |
        v
local gVisor OR dedicated DigitalOcean gVisor node
        |
        v
validation receipt + invariant proof
        |
        v
rebuildable chromatic evidence store
```

A chromatic address is a retrieval and grouping hint only. It does not establish exploitability.
Likewise, `reproduced` means that the submitted validation command produced an expected sandbox
outcome against the exact submitted source digest. It does **not** prove production reachability,
attacker control, impact, or authorization beyond the supplied test fixture.

## 1. Passive scan

```bash
python main.py --cli /path/to/repo --format json --output daybreak.json
```

## 2. Compile security surfaces

```bash
python security_lab.py surface --report daybreak.json > surfaces.json
```

The 16-byte security coordinate encodes weakness family, trust boundary, sink class,
severity/confidence, validation state, package/file/symbol scope, rule identity, and invariant
shape. Retrieval is hierarchical: symbol/file evidence is preferred before package/boundary and
weakness-family fallback.

## 3. Plan an isolated reproduction

Daybreak never invents an external target. Supply a local regression/reproduction command and an
immutable image digest.

```bash
python security_lab.py plan \
  --report daybreak.json \
  --fingerprint 0123456789abcdef0123 \
  --source /path/to/repo \
  --image 'registry.example/daybreak-python@sha256:<64-hex>' \
  --output poc-job.json \
  -- python -m pytest -q tests/security/test_regression.py
```

The source digest/bundle excludes VCS data, common caches, `.env*`, common private-key filenames,
symlinks, and oversized files. This is transmission minimization, **not** a guarantee that source
contains no sensitive information. Review the repository before remote submission.

## 4. Local gVisor validation

```bash
python security_lab.py validate-local \
  --job poc-job.json \
  --source /path/to/repo \
  --output validation-receipt.json
```

The generated container invocation enforces:

- `--pull=never` (the immutable image must already be administrator-approved/present)\n- `--runtime=runsc`
- `--network=none`
- read-only root filesystem and read-only `/source`
- `--cap-drop=ALL`
- `--security-opt=no-new-privileges`
- non-root numeric uid/gid
- PID, CPU, memory, wall-clock, and output ceilings
- tmpfs-only scratch space
- an allowlisted, secret-rejecting environment
- argv execution without a shell inserted by Daybreak

## 5. Dedicated DigitalOcean node

See [infra/digitalocean/README.md](infra/digitalocean/README.md).

The node is designed as a dedicated disposable Ubuntu Droplet with:

- a DigitalOcean Cloud Firewall plus host UFW;
- gVisor `runsc`, configured with `systrap` for a VM-hosted node;
- separate interactive administrator and forced-command runner SSH identities;
- strict host-key verification from the Daybreak client;
- no SSH password authentication, agent forwarding, TCP forwarding, tunneling, or PTY for the
  runner identity;
- a root-owned, commit-pinned Daybreak validation surface;
- a DOCKER-USER metadata-endpoint deny rule;
- networkless PoC containers even though the host retains tightly bounded maintenance egress.

Remote submission:

```bash
python security_lab.py validate-remote \
  --job poc-job.json \
  --source /path/to/repo \
  --host daybreak-runner@VALIDATOR_IP \
  --identity-file ~/.ssh/daybreak_runner \
  --known-hosts ~/.ssh/daybreak_validator_known_hosts \
  --output remote-receipt.json
```

## 6. Derived security memory

```bash
python security_lab.py store-ingest \
  --db daybreak-security.sqlite3 \
  --report daybreak.json

python security_lab.py store-receipt \
  --db daybreak-security.sqlite3 \
  --receipt remote-receipt.json
```

This SQLite database is a **rebuildable acceleration surface**. Scanner reports, repository state,
retained validation receipts, and human authorization remain authoritative. Historical similarity
can prioritize which validation strategy to reuse; it cannot prove that a present candidate is a
vulnerability.

## PoC rules

The Security Lab is deliberately constrained to benign reproduction and regression validation:

- no internet or LAN access from submitted containers;
- no production credentials or secret-like environment names;
- no privileged mode, added capabilities, host devices, Docker socket, or writable source mount;
- no mutable image tags;
- no symlinks or special files in source bundles;
- no shell interpolation added by Daybreak;
- no implicit target discovery or background persistence;
- no claim that sandbox reproduction equals production exploitability.

When a candidate needs a network peer, use a purpose-built local fixture/mock in the same
authorized test harness instead of opening internet egress.

## Authority order

For security decisions, Daybreak uses this order:

1. current repository/source and explicit authorization;
2. deterministic scanner evidence and exact source spans;
3. observed isolated-validation receipts and invariant proof;
4. semantic/chromatic/historical similarity.

Lower layers may focus inspection or suggest a validation strategy. They never override current
evidence.
