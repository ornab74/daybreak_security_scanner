# AWS KVM lab guide

## Purpose and scope

The AWS lab supplies a customer-controlled Intel Linux instance with AWS's
documented nested-virtualization feature enabled for authorized KVM experiments.
It does not reproduce Google's kvmCTF infrastructure by itself and does not
authorize testing of AWS, Nitro, the physical host, other tenants, or public
targets.

The current target research facts and official rules are kept in
`kvmctf_lab.py`. Always re-read the official kvmCTF rules before reserving a slot
or submitting a result.

## Verified instance contract

AWS now supports KVM nested virtualization on selected virtual Intel instance
families. Daybreak's verified checkpoint uses one `c7i.xlarge` launched with
`CpuOptions.NestedVirtualization=enabled`. It has 4 vCPUs, so an 8-vCPU Standard
On-Demand quota is sufficient. Live `DescribeInstanceTypes` metadata must still
advertise `nested-virtualization`, and availability, price, quota, and supported
zones are rediscovered immediately before every launch.

## Authentication

Daybreak implements AWS Signature Version 4 directly over `httpx`. It currently
supports regional STS identity verification and the AWS EC2 Query API. No
credential is written into a request log.

### Transport architecture

The supported AWS transport for this workflow is Daybreak's existing
`AWSClient` in `kvmctf_lab.py`: bounded `httpx` requests signed by the local
SigV4 implementation, with EC2 operations sent through `AWSClient.ec2_query()`.
The workflow intentionally does **not** depend on `boto3` or `botocore`.

Add discovery, DryRun, launch, console polling, and cleanup as small EC2 Query
API operations on that client. Test request signing and parsing with
`httpx.MockTransport`; never log credentials, authorization headers, session
tokens, or complete account identifiers. Do not install an AWS SDK merely for
waiters or discovery--use bounded polling with explicit deadlines instead. An
SDK migration would change credential resolution, retries, dependencies, and
the reviewed request boundary, so it requires a separate, explicit architecture
decision and corresponding tests.

Use the least-privilege policy template:

[aws-daybreak-iam-policy.json](aws-daybreak-iam-policy.json)

The template allows discovery and tag-constrained lifecycle actions for the
approved instance families. Review it against the exact workflow before use.

## Safe launch contract

A Daybreak KVM node must satisfy all of these conditions:

- exactly one approved `c7i.xlarge` instance;
- `CpuOptions.NestedVirtualization=enabled` in DryRun and launch;
- an explicit region and availability zone with a live offering;
- a current trusted Linux AMI resolved by owner and name;
- a default or explicitly approved VPC/subnet;
- no inbound ports for console-log-only testing;
- encrypted EBS with the minimum practical capacity;
- tags `ManagedBy=Daybreak` and `Purpose=Authorized-KVM-Research`;
- instance-initiated shutdown behavior set to `terminate`;
- a bootstrap watchdog that shuts down even when the test fails;
- bounded commands and output;
- a retained launch, evidence, termination, and final-state receipt.

The launch is blocked if price, quota, AMI ownership, network boundary, cleanup
behavior, or the exact request cannot be established.

Daybreak only reads the applied quota during discovery and never submits a quota
increase automatically. The approved node consumes 4 vCPUs, and the current
8-vCPU account quota passes this gate when no conflicting On-Demand usage is
present.

## Executable workflow

Run each command from the Daybreak project virtual environment. Discovery is
read-only and writes an owner-only receipt. If no suitable zero-ingress group
exists, an executable stage creates one tagged temporary group, verifies it,
uses it for the exact DryRun/launch, and deletes it after ENI teardown. Launch
requires the explicit `--execute` flag.

```bash
./.venv/bin/python aws_kvm_workflow.py discover
./.venv/bin/python aws_kvm_workflow.py dry-run --execute
./.venv/bin/python aws_kvm_workflow.py launch --execute
```

The launch command has two independent cleanup controls: a guest shutdown
watchdog and a controller `finally` path that requests termination and verifies
the final state. The initial workload only opens `/dev/kvm`, creates one VM and
vCPU, runs a single `HLT`, captures console evidence, and exits. It does not run
the VMX candidate, an exploit, or a stress workload. Receipts are written under
the Daybreak user-data directory and mirrored into the Bounty workspace run and
memory surfaces.

## Test order

1. Confirm STS identity and region.
2. Resolve offerings, AMI, VPC, subnet, and security group.
3. Run `RunInstances` with `DryRun=true` using the exact final parameters.
4. Launch and wait for `running`/status checks.
5. Verify CPU model, VMX, kernel, `/dev/kvm`, and `KVM_GET_API_VERSION`.
6. Run a simple matched KVM control.
7. Run the bounded VMX MSR-list baseline only after the control passes.
8. Preserve hashes, stdout/stderr, kernel messages, configuration, and timing.
9. Shut down, verify `terminated`, and check for leftover volumes, addresses,
   security groups, keys, or snapshots.

## Research interpretation

The existing `vmx_msr_list_baseline.c` is deliberately not an exploit. It
measures ordinary nested VM-entry/exit MSR-list handling. A later recovery-path
experiment must have explicit controls, counters, and stop conditions. A crash
or timing anomaly is not sufficient evidence of a kvmCTF-eligible issue.
