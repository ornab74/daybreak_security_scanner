# Provider and program integrations

## OpenAI

OpenAI powers optional model-assisted layers. Local scans, evidence import,
project browsing, and deterministic checks remain available without it. Model
responses are untrusted until tied to source evidence and independently tested.

The Orchestra workspace supports separate Scout and Challenger model IDs,
thinking levels, streamed output, bounded turns, feedback, and an operator
continuation decision. Unsupported model IDs must fail visibly rather than being
silently replaced.

## AWS

AWS integration uses explicit SigV4 signing over `httpx`. Current verified scope
includes STS identity and EC2 discovery. The provisioning workflow is designed
around one short-lived, automatically terminating bare-metal research node.

## DigitalOcean

Daybreak can authenticate, discover resources, and manage general compute
workflows with the DigitalOcean API. DigitalOcean's acceptable-use terms require
prior written authorization for security research using its services. Do not run
the KVM research workload there without that authorization.

## HackerOne

The HackerOne connector is read-only and can normalize:

- the authenticated researcher's reports;
- available programs;
- a selected program's structured scopes.

Before cloning or testing a repository, Daybreak must retain the selected
program, exact asset, scope status, testing restrictions, and retrieval time.
Repository discovery does not itself authorize testing.

Expected credential fields are the HackerOne API identifier and API token.

## Bugcrowd

The Bugcrowd connector provides a bounded read-only submissions foundation.
Researcher API access varies by account and grant. If the endpoint is unavailable,
Daybreak reports the limitation and does not scrape or emulate unsupported
access.

## Future scope-gated project workflow

The planned workflow is intentionally gated:

1. Synchronize programs and scopes read-only.
2. Select one exact in-scope asset.
3. Preserve the rules and scope receipt.
4. Clone only an explicitly in-scope repository URL.
5. Run local deterministic scans first.
6. Use models to prioritize evidence, not to manufacture findings.
7. Build a bounded PoC only for the selected authorized asset.
8. Preserve reproducibility and disclosure records without submitting
   automatically.

No connector currently submits reports or mutates HackerOne/Bugcrowd state.
