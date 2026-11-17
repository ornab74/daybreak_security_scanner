# Dedicated DigitalOcean gVisor validation node

This Terraform module creates a **dedicated, disposable validation Droplet** for Daybreak PoC
reproduction jobs. It is not a public scanning service and it must not contain production
credentials.

The node is deliberately split into two identities:

- `daybreak-admin`: interactive key-only maintenance identity;
- `daybreak-runner`: non-login submission identity whose SSH key is forced to
  `sudo -n /usr/local/bin/daybreak-node validate-stdin`.

The runner is **not** a member of the Docker group. Its sudo policy permits only that exact
root-owned fixed command.

## Security properties

- Ubuntu 24.04, DigitalOcean Cloud Firewall, host UFW, SSH keys only, root/password login disabled.
- Cloud ingress exposes SSH only to the exact `admin_cidr` and `runner_cidr`; variables require
  one IPv4 `/32` or IPv6 `/128`.
- Docker registers gVisor `runsc` with the `systrap` platform; every validation job also
  requests `--runtime=runsc` explicitly.
- Every PoC container has network disabled, read-only root/source, all capabilities dropped,
  no-new-privileges, non-root uid/gid, PID/memory/CPU/time/output limits, and tmpfs scratch only.
- Docker traffic to `169.254.169.254` is blocked as a second defense against cloud metadata
  access if networking is ever accidentally enabled.
- The validation code is downloaded from a **40-character immutable Git commit SHA** supplied as
  `daybreak_ref`.
- Validation jobs use Docker `--pull=never`; an administrator must pre-pull/approve every immutable image digest before it can run. Job submission therefore cannot make the host ingest arbitrary registry content.\n- The node host retains restricted outbound HTTP/HTTPS/DNS/NTP for bootstrap, security updates,\n  and administrator-controlled image pulls. Submitted containers independently have `--network=none`.

## Provision

Create two distinct SSH keypairs and restrict both source addresses as narrowly as possible:

```bash
cd infra/digitalocean
export TF_VAR_do_token='...'

terraform init
terraform plan \
  -var='admin_cidr=203.0.113.10/32' \
  -var='runner_cidr=203.0.113.10/32' \
  -var='admin_public_key=ssh-ed25519 AAAA...' \
  -var='runner_public_key=ssh-ed25519 AAAA...' \
  -var='daybreak_ref=<40-hex-commit>'

terraform apply
```

Do not put the DigitalOcean token or private SSH material in a checked-in `.tfvars` file.

Before accepting jobs, use the admin identity to pull only the approved immutable validation images, for example `sudo docker pull registry.example/daybreak-python@sha256:<digest>`. Record the digest in your assessment evidence.\n\nAfter provisioning, capture the server host key through an authenticated channel into a dedicated
`known_hosts` file. `security_lab.py validate-remote` uses strict host-key checking and does
not accept unknown hosts automatically.

## Node lifecycle

Treat the validator as ephemeral. Rebuild it after unusual/high-risk validation work rather than
accumulating state. Destroy it when no longer needed:

```bash
terraform destroy
```

The PoC layer is for authorized local reproduction and regression validation. It intentionally
does not expose internet/LAN access from test containers. If a candidate requires a network peer,
use a purpose-built local fixture inside the authorized test harness instead of opening external
egress.

## Validation after provisioning

From the admin account, verify the runtime and firewall state before accepting jobs:

```bash
sudo docker info --format '{{json .Runtimes}}'
sudo runsc --version
sudo ufw status verbose
sudo iptables -S DOCKER-USER
sudo sshd -T | grep -E 'passwordauthentication|permitrootlogin|allowtcpforwarding'
```

Then submit a benign sentinel job first and retain its Daybreak validation receipt. A successful
sentinel demonstrates the configured execution path; it is not a security certification of the
host.
