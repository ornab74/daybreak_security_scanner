# AWS KVM lab guide

## Purpose and scope

The AWS lab supplies a customer-controlled Intel bare-metal Linux host for
authorized KVM experiments. It does not reproduce Google's kvmCTF infrastructure
by itself and does not authorize testing of AWS, Nitro, the physical host, other
tenants, or public targets.

The current target research facts and official rules are kept in
`kvmctf_lab.py`. Always re-read the official kvmCTF rules before reserving a slot
or submitting a result.

## Why bare metal

Ordinary EC2 virtual machines generally do not expose the host virtualization
extensions needed to run KVM as the local hypervisor. Intel bare-metal instance
types such as `c5n.metal`, `c5.metal`, or `m5zn.metal` can provide `/dev/kvm`.
Availability, quota, price, and supported zones must be discovered immediately
before launch.

## Authentication

Daybreak implements AWS Signature Version 4 directly over `httpx`. It currently
supports regional STS identity verification and the AWS EC2 Query API. No
credential is written into a request log.

Use the least-privilege policy template:

[aws-daybreak-iam-policy.json](aws-daybreak-iam-policy.json)

The template allows discovery and tag-constrained lifecycle actions for the
approved instance families. Review it against the exact workflow before use.

## Safe launch contract

A Daybreak KVM node must satisfy all of these conditions:

- exactly one approved bare-metal instance;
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
