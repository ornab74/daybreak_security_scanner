# Daybreak Advanced Security Agent Graph

Daybreak's advanced agent system is a layered **defensive software-security research and
remediation graph**. It is not a single autonomous pentesting agent.

The passive scanner remains the first source of deterministic evidence, and the agent graph may
also inspect bounded repository source to discover compositional edges that line-oriented rules
miss. Repository code is not executed during discovery.

## Discovery graph

```text
Repository + deterministic findings
              |
              v
          Edge Finder
              |
              v
     Domain specialist router
      /   /   |   \   \
 trust parser identity temporal ...
              |
              v
      Independent falsifier
              |
        survives?
         /     \
       no       yes
       |         |
    reject       v
          Safe reproduction designer
                    |
                    v
          gVisor-compatible contract
```

Specialists currently include:

1. trust-boundary / source-to-sink graph
2. identity, authorization, and tenant isolation
3. multi-parser / canonicalization differentials
4. temporal / concurrency / distributed state
5. native memory / unsafe / FFI
6. software supply-chain / CI / build trust
7. cloud / container / IaC / secret boundaries
8. network semantics / routing / SSRF
9. cryptographic trust / signatures / key lifecycle

A separate skeptical falsifier must try to disprove every candidate before Daybreak creates a
reproduction plan.

## Remediation graph

```text
surviving case + reproduction contract
              |
              v
        Patch Architect
              |
              v
       Patch Implementer
              |
              v
   Adversarial Patch Reviewer
              |
              v
 Property/Fuzz/Test Designer
              |
              v
     temporary safe workspace
              |
              v
        gVisor validation
              |
              v
  Retest/Repatch Orchestrator
       |               |
  remediated       repatch required
                       |
                       +----> generation P2/P3
```

Automatic remediation is capped at **three patch generations**. A patch is first applied only to
a temporary copy of the safe source bundle. The original repository is untouched unless the
operator explicitly supplies `--apply-final`, the orchestration result is remediated, and the
original repository digest still matches the lease captured before the loop started.

Daybreak will not certify a remediation when no post-patch isolated validation receipt was
observed. Plan-only runs can generate designs/diffs/tests, but the program gate forces the final
status to remain inconclusive.

## Typed handoffs

`agent_models.py` defines the handoff schemas. Important contracts include:

- `EdgeDossier` / `EdgeCandidate`
- `SpecialistReport`
- `FalsificationReport`
- `ReproductionPlan`
- `PatchArchitecture`
- `PatchBundle`
- `PatchReview`
- `SecurityTestPlan`
- `ValidationObservation`
- `RemediationDecision`
- `RemediationCaseFile`

This is intentional: a model cannot silently turn an earlier hypothesis into a later confirmed
fact by changing prose. Each stage receives explicit evidence, counterevidence, unknowns, and the
previous stage's typed result.

## Prompt registry

`agent_prompts.py` contains long, fixed developer contracts for:

- Edge Finder
- Trust Graph
- Identity/Authority
- Parser Differential
- Temporal/Concurrency
- Native Memory/FFI
- Supply Chain
- Infrastructure
- Network/Protocol
- Cryptographic Trust
- Independent Falsifier
- Safe Reproduction Designer
- Patch Architect
- Patch Implementer
- Adversarial Patch Reviewer
- Security Test Designer
- Retest/Repatch Orchestrator

All agents share the same authority hierarchy:

1. current source and explicit authorization
2. deterministic source/configuration evidence
3. isolated gVisor validation receipts
4. chromatic/historical/model similarity

Historical or chromatic similarity is never proof.

## GUI

The desktop workbench contains an **Edge Agents** tab.

Choose a repository, enter the authorized research goal, and run **Discover extreme edges**.
The GUI executes the read-only discovery chain:

```text
Edge Finder -> specialist -> falsifier -> reproduction designer
```

It does not execute repository code.

## CLI discovery

```bash
python agent_cli.py discover \
  --root /path/to/repo \
  --task "Find critical compositional security edges in authentication, parsing, CI, and cloud boundaries" \
  --max-edges 6 \
  --output discovery.json
```

The CLI uses the saved Daybreak provider profile when present, otherwise
`OPENAI_API_KEY` / `DAYBREAK_MODEL`.

## Full gVisor remediation loop

Local dedicated validator:

```bash
python agent_cli.py remediate \
  --root /path/to/repo \
  --discovery discovery.json \
  --edge EDGE-001 \
  --validation-image 'registry.example/daybreak-python@sha256:<64-hex>' \
  --local-gvisor \
  --output remediation.json
```

Remote DigitalOcean validator:

```bash
python agent_cli.py remediate \
  --root /path/to/repo \
  --discovery discovery.json \
  --edge EDGE-001 \
  --validation-image 'registry.example/daybreak-python@sha256:<64-hex>' \
  --remote-host daybreak-runner@VALIDATOR_IP \
  --identity-file ~/.ssh/daybreak_runner \
  --known-hosts ~/.ssh/daybreak_validator_known_hosts \
  --output remediation.json
```

The immutable image must already be operator-approved and present on the validator because the
sandbox uses Docker `--pull=never`.

To generate architecture/diffs/test plans without executing tests:

```bash
python agent_cli.py remediate \
  --root /path/to/repo \
  --discovery discovery.json \
  --edge EDGE-001 \
  --plan-only \
  --output remediation-plan.json
```

Plan-only results cannot be marked remediated by the program gate.

## Final application

`--apply-final` is deliberately separate from validation. When enabled, Daybreak:

1. records the original canonical safe-source digest;
2. applies model patches to a temporary workspace;
3. validates the patched digest through the configured gVisor backend;
4. requires independent review and orchestration convergence;
5. checks that the real repository still has the original digest;
6. atomically replaces only the touched regular files.

If another process modifies the repository during the run, the digest lease fails and Daybreak
refuses the final write.

## Security boundaries

The graph does not:

- scan arbitrary internet systems;
- use external targets in reproduction contracts;
- retrieve or replay production secrets;
- enable container networking;
- grant privileged Docker/container settings;
- let the Edge Finder patch code;
- let the Patch Implementer approve itself;
- treat model confidence as vulnerability proof;
- treat a pre-patch validation receipt as evidence for a post-patch digest.

The system is intended to make **reasoning depth and evidence convergence** stronger while keeping
execution bounded and independently observable.
