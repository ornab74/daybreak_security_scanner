#!/usr/bin/env python3
"""Fail-closed AWS nested-virtualization /dev/kvm control workflow for Daybreak.

This module uses Daybreak's local httpx/SigV4 transport. It intentionally does
not use boto3, SSH, inbound firewall rules, or credentials in instance user data.
The first launch stage is a bounded KVM control only; it is not an exploit run.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import secrets
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

from platformdirs import user_data_dir

from kvmctf_lab import AWSClient, AWSError, _atomic_private_json


SCHEMA = "daybreak.aws-kvm-control.v2"
REGION = "us-east-1"
APPROVED_INSTANCE_TYPES = ("c7i.xlarge",)
UBUNTU_OWNER_ID = "099720109477"
STANDARD_VCPU_QUOTA_CODE = "L-1216C47A"
MAX_USER_DATA_BYTES = 16 * 1024
DEFAULT_MAX_HOURLY_USD = 0.30
DEFAULT_MAX_RUNTIME_MINUTES = 15
TAG_MANAGED_BY = "Daybreak"
TAG_PURPOSE = "Authorized-KVM-Research"
KVMCTF_ARCHIVE_URL = "https://storage.googleapis.com/kvmctf/latest.tar.gz"
KVMCTF_ARCHIVE_BYTES = 3_475_727_211
NO_SECURITY_GROUP_BLOCKER = (
    "No security group with zero ingress and bounded outbound access was found."
)
ID_PATTERNS = {
    "ami": re.compile(r"^ami-[0-9a-f]{8,32}$"),
    "instance": re.compile(r"^i-[0-9a-f]{8,32}$"),
    "security_group": re.compile(r"^sg-[0-9a-f]{8,32}$"),
    "subnet": re.compile(r"^subnet-[0-9a-f]{8,32}$"),
    "vpc": re.compile(r"^vpc-[0-9a-f]{8,32}$"),
}

DATA_ROOT = Path(
    os.getenv("DAYBREAK_DATA_DIR", "").strip()
    or user_data_dir("DaybreakSecurityScanner", "Local")
)
DEFAULT_RECEIPT_DIR = DATA_ROOT / "aws-kvm"
DEFAULT_CONTROL_FILE = DEFAULT_RECEIPT_DIR / "control.json"
POC_HARNESS_ROOT = Path(__file__).resolve().parent / "poc_harnesses"


AWS_KVM_USER_DATA = r'''#!/bin/bash
set -Eeuo pipefail
exec > >(tee -a /var/log/daybreak-kvm-control.log /dev/console) 2>&1

result=FAIL
finish() {
  rc=$?
  echo "DAYBREAK_SCRIPT_RC=${rc}"
  echo "DAYBREAK_RESULT=${result}"
  echo "DAYBREAK_COMPLETE=1"
  sync
  sleep 180
  shutdown -h now || poweroff -f || true
}
trap finish EXIT

# In-guest backstop; the controller also has an independent deadline/cleanup.
shutdown -h +12
echo 'DAYBREAK_STAGE=boot'
printf 'DAYBREAK_UNAME='; uname -a
printf 'DAYBREAK_CPU='; lscpu | sed -n 's/^Model name:[[:space:]]*//p' | head -n 1
if grep -qw vmx /proc/cpuinfo; then
  echo 'DAYBREAK_VMX=present'
else
  echo 'DAYBREAK_VMX=absent'
  exit 20
fi

export DEBIAN_FRONTEND=noninteractive
timeout 300 apt-get -o Acquire::Retries=2 update -qq
timeout 300 apt-get -o Acquire::Retries=2 install -y -qq build-essential
echo 'DAYBREAK_BUILD_DEPS=PASS'
modprobe kvm
modprobe kvm_intel || true
test -c /dev/kvm
printf 'DAYBREAK_NESTED='; cat /sys/module/kvm_intel/parameters/nested
grep -Eq '^(Y|1)$' /sys/module/kvm_intel/parameters/nested
ls -l /dev/kvm | sed 's/[[:space:]][[:space:]]*/ /g'

cat >/tmp/daybreak_kvm_control.c <<'DAYBREAK_C'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

static void fail(const char *step) {
    fprintf(stderr, "DAYBREAK_KVM_CONTROL=FAIL step=%s errno=%d\n", step, errno);
    exit(1);
}

int main(void) {
    int kvm = open("/dev/kvm", O_RDWR | O_CLOEXEC);
    if (kvm < 0) fail("open");
    int api = ioctl(kvm, KVM_GET_API_VERSION, 0);
    if (api != KVM_API_VERSION) fail("api-version");
    int vm = ioctl(kvm, KVM_CREATE_VM, 0);
    if (vm < 0) fail("create-vm");
    uint8_t *memory = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (memory == MAP_FAILED) fail("map-guest");
    memory[0] = 0xf4; /* HLT */
    struct kvm_userspace_memory_region region = {
        .slot = 0, .guest_phys_addr = 0, .memory_size = 4096,
        .userspace_addr = (uint64_t)memory,
    };
    if (ioctl(vm, KVM_SET_USER_MEMORY_REGION, &region) < 0) fail("set-memory");
    int vcpu = ioctl(vm, KVM_CREATE_VCPU, 0);
    if (vcpu < 0) fail("create-vcpu");
    int run_size = ioctl(kvm, KVM_GET_VCPU_MMAP_SIZE, 0);
    if (run_size < (int)sizeof(struct kvm_run)) fail("run-size");
    struct kvm_run *run = mmap(NULL, (size_t)run_size, PROT_READ | PROT_WRITE,
                               MAP_SHARED, vcpu, 0);
    if (run == MAP_FAILED) fail("map-run");
    struct kvm_sregs sregs;
    if (ioctl(vcpu, KVM_GET_SREGS, &sregs) < 0) fail("get-sregs");
    sregs.cs.base = 0;
    sregs.cs.selector = 0;
    if (ioctl(vcpu, KVM_SET_SREGS, &sregs) < 0) fail("set-sregs");
    struct kvm_regs regs = {.rip = 0, .rflags = 2};
    if (ioctl(vcpu, KVM_SET_REGS, &regs) < 0) fail("set-regs");
    if (ioctl(vcpu, KVM_RUN, 0) < 0) fail("run");
    if (run->exit_reason != KVM_EXIT_HLT) {
        fprintf(stderr, "DAYBREAK_KVM_CONTROL=FAIL step=exit reason=%u\n",
                run->exit_reason);
        return 1;
    }
    printf("DAYBREAK_KVM_API_VERSION=%d\n", api);
    printf("DAYBREAK_KVM_CONTROL=PASS exit=HLT\n");
    return 0;
}
DAYBREAK_C

sha256sum /tmp/daybreak_kvm_control.c | sed 's/^/DAYBREAK_SOURCE_SHA256=/'
cc -O2 -Wall -Wextra -Werror /tmp/daybreak_kvm_control.c -o /tmp/daybreak_kvm_control
sha256sum /tmp/daybreak_kvm_control | sed 's/^/DAYBREAK_BINARY_SHA256=/'
timeout 30 /tmp/daybreak_kvm_control
dmesg --level=err,warn 2>/dev/null | tail -n 80 || true
result=PASS
'''

AWS_KVM_ARCHIVE_PREFLIGHT_USER_DATA = rf'''#!/bin/bash
set -Eeuo pipefail
exec > >(tee -a /var/log/daybreak-kvmctf-archive.log /dev/console) 2>&1

result=FAIL
archive=/var/tmp/kvmctf-latest.tar.gz
finish() {{
  rc=$?
  echo "DAYBREAK_SCRIPT_RC=${{rc}}"
  echo "DAYBREAK_RESULT=${{result}}"
  echo "DAYBREAK_COMPLETE=1"
  sync
  # EC2 serial console collection is asynchronous. Give the final bounded
  # receipt time to flush before instance-initiated termination.
  sleep 180
  shutdown -h now || poweroff -f || true
}}
trap finish EXIT

shutdown -h +12
echo 'DAYBREAK_STAGE=archive-preflight'
echo 'DAYBREAK_ARCHIVE_HOST=storage.googleapis.com'
echo 'DAYBREAK_ARCHIVE_EXPECTED_BYTES={KVMCTF_ARCHIVE_BYTES}'
available=$(df --output=avail -B1 /var/tmp | tail -n 1 | tr -d ' ')
echo "DAYBREAK_DISK_AVAILABLE_BYTES=${{available}}"
test "${{available}}" -ge 8000000000

export DEBIAN_FRONTEND=noninteractive
timeout 300 apt-get -o Acquire::Retries=2 update -qq
timeout 300 apt-get -o Acquire::Retries=2 install -y -qq ca-certificates curl gzip tar
timeout 720 curl --fail --location --silent --show-error --proto '=https' --tlsv1.2 \
  --retry 3 --retry-all-errors --connect-timeout 20 \
  --max-time 700 --max-filesize 3600000000 \
  --output "${{archive}}" '{KVMCTF_ARCHIVE_URL}'
actual=$(stat -c %s "${{archive}}")
echo "DAYBREAK_ARCHIVE_ACTUAL_BYTES=${{actual}}"
test "${{actual}}" -eq {KVMCTF_ARCHIVE_BYTES}
sha256sum "${{archive}}" | sed 's/^/DAYBREAK_ARCHIVE_SHA256=/'
timeout 600 tar -tzf "${{archive}}" | awk '
  BEGIN {{ count=0 }}
  /(^|\/)(bzImage|vmlinuz|vmlinux|\.config|config|qemu[^\/]*|[^\/]*patch|gcc_version|binutils_version)$/ {{
    if (count < 160) {{ print "DAYBREAK_TARGET_ENTRY=" $0; count++ }}
  }}
  END {{ print "DAYBREAK_TARGET_ENTRY_COUNT=" count }}
'
echo 'DAYBREAK_ARCHIVE_GZIP=PASS'
rm -f "${{archive}}"
echo 'DAYBREAK_ARCHIVE_REMOVED=1'
result=PASS
'''

AWS_KVM_TARGET_BOOT_CONTROL_USER_DATA = rf'''#!/bin/bash
set -Eeuo pipefail
exec > >(tee -a /var/log/daybreak-target-boot.log /dev/console) 2>&1
archive=/var/tmp/kvmctf-latest.tar.gz
release=6.18.54-kasan+
finish() {{
  rc=$?
  echo "DAYBREAK_SCRIPT_RC=${{rc}}"
  echo 'DAYBREAK_RESULT=FAIL'
  echo 'DAYBREAK_COMPLETE=1'
  sync; sleep 180
  shutdown -h now || poweroff -f || true
}}
trap finish EXIT
shutdown -h +12
echo 'DAYBREAK_STAGE=target-boot-prepare'
export DEBIAN_FRONTEND=noninteractive
timeout 300 apt-get -o Acquire::Retries=2 update -qq
timeout 300 apt-get -o Acquire::Retries=2 install -y -qq ca-certificates curl gzip tar initramfs-tools kexec-tools
timeout 720 curl --fail --location --silent --show-error --proto '=https' --tlsv1.2 \
  --retry 3 --retry-all-errors --connect-timeout 20 --max-time 700 \
  --max-filesize 3600000000 --output "${{archive}}" '{KVMCTF_ARCHIVE_URL}'
test "$(stat -c %s "${{archive}}")" -eq {KVMCTF_ARCHIVE_BYTES}
tar -xzf "${{archive}}" -C /var/tmp \
  kvmctf-6.18.54/bzImage/bzImage \
  kvmctf-6.18.54/modules/6.18.54-kasan+
install -m 0644 /var/tmp/kvmctf-6.18.54/bzImage/bzImage "/boot/vmlinuz-${{release}}"
rm -rf "/lib/modules/${{release}}"
cp -a "/var/tmp/kvmctf-6.18.54/modules/${{release}}" "/lib/modules/${{release}}"
depmod "${{release}}"
update-initramfs -c -k "${{release}}"

cat >/usr/local/sbin/daybreak-target-control <<'DAYBREAK_STAGE2'
#!/bin/bash
set -Eeuo pipefail
exec > >(tee -a /var/log/daybreak-target-control.log /dev/console) 2>&1
result=FAIL
finish() {{
  rc=$?
  echo "DAYBREAK_SCRIPT_RC=${{rc}}"
  echo "DAYBREAK_RESULT=${{result}}"
  echo 'DAYBREAK_COMPLETE=1'
  sync; sleep 180
  shutdown -h now || poweroff -f || true
}}
trap finish EXIT
shutdown -h +8
echo 'DAYBREAK_STAGE=target-boot-control'
printf 'DAYBREAK_TARGET_UNAME='; uname -r
test "$(uname -r)" = '6.18.54-kasan+'
grep -qw vmx /proc/cpuinfo
modprobe kvm
modprobe kvm_intel || true
test -c /dev/kvm
python3 - <<'DAYBREAK_PY'
import fcntl, os
fd = os.open('/dev/kvm', os.O_RDWR | os.O_CLOEXEC)
api = fcntl.ioctl(fd, 0xAE00, 0)
assert api == 12, api
vm = fcntl.ioctl(fd, 0xAE01, 0)
assert vm >= 0, vm
os.close(vm); os.close(fd)
print('DAYBREAK_TARGET_KVM_API=12')
print('DAYBREAK_TARGET_CREATE_VM=PASS')
DAYBREAK_PY
result=PASS
DAYBREAK_STAGE2
chmod 0700 /usr/local/sbin/daybreak-target-control
cat >/etc/systemd/system/daybreak-target-control.service <<'DAYBREAK_UNIT'
[Unit]
Description=Daybreak exact kvmCTF target control
After=multi-user.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/daybreak-target-control
[Install]
WantedBy=multi-user.target
DAYBREAK_UNIT
systemctl enable daybreak-target-control.service
kexec -l "/boot/vmlinuz-${{release}}" \
  --initrd="/boot/initrd.img-${{release}}" \
  --command-line="$(cat /proc/cmdline)"
echo 'DAYBREAK_TARGET_BOOT_PREPARED=1'
rm -f "${{archive}}"
sync
trap - EXIT
systemctl kexec
'''

AWS_KVM_EXPLORATORY_VMX_USER_DATA = r'''#!/bin/bash
set -Eeuo pipefail
exec > >(tee -a /var/log/daybreak-exploratory-vmx.log /dev/console) 2>&1
result=FAIL
finish() {
  rc=$?
  echo "DAYBREAK_SCRIPT_RC=${rc}"
  echo "DAYBREAK_RESULT=${result}"
  echo 'DAYBREAK_COMPLETE=1'
  sync; sleep 180
  shutdown -h now || poweroff -f || true
}
trap finish EXIT
shutdown -h +12
echo 'DAYBREAK_STAGE=exploratory-vmx'
printf 'DAYBREAK_EXPLORATORY_UNAME='; uname -r
grep -qw vmx /proc/cpuinfo
export DEBIAN_FRONTEND=noninteractive
timeout 300 apt-get -o Acquire::Retries=2 update -qq
timeout 420 apt-get -o Acquire::Retries=2 install -y -qq qemu-system-x86 git build-essential
mkdir /tmp/kvm-unit-tests
git -C /tmp/kvm-unit-tests init -q
git -C /tmp/kvm-unit-tests remote add origin https://gitlab.com/kvm-unit-tests/kvm-unit-tests.git
timeout 180 git -C /tmp/kvm-unit-tests fetch --depth 1 origin ea91ac1763561b23e7eba3f7c1fa3d45f29b89be
git -C /tmp/kvm-unit-tests checkout -q --detach FETCH_HEAD
test "$(git -C /tmp/kvm-unit-tests rev-parse HEAD)" = ea91ac1763561b23e7eba3f7c1fa3d45f29b89be
echo 'DAYBREAK_KUT_COMMIT=ea91ac1763561b23e7eba3f7c1fa3d45f29b89be'
(cd /tmp/kvm-unit-tests && timeout 120 ./configure && timeout 300 make -j4)
runner=/tmp/kvm-unit-tests/run_tests.sh
test -x "${runner}"
echo "DAYBREAK_KUT_RUNNER=${runner}"
set +e
(cd /tmp/kvm-unit-tests && ACCEL=kvm timeout 180 ./x86/run ./x86/vmx.flat \
  -cpu host -append 'EPT_A/D_disabled vmx_nmi_window_test vmx_guest_state_area_test') \
  2>&1 | tee /tmp/daybreak-vmx-tests.log
test_rc=${PIPESTATUS[0]}
set -e
tail -n 120 /tmp/daybreak-vmx-tests.log | sed 's/^/DAYBREAK_VMX_TEST_LOG=/'
echo "DAYBREAK_VMX_TEST_RC=${test_rc}"
test "${test_rc}" -eq 0
echo 'DAYBREAK_EXPLORATORY_VMX=PASS'
result=PASS
'''

AWS_KVM_EXPLORATORY_XSAVE_USER_DATA = AWS_KVM_EXPLORATORY_VMX_USER_DATA.replace(
    "DAYBREAK_STAGE=exploratory-vmx", "DAYBREAK_STAGE=exploratory-xsave"
).replace(
    "DAYBREAK_EXPLORATORY_UNAME=", "DAYBREAK_XSAVE_UNAME="
).replace(
    "(cd /tmp/kvm-unit-tests && ACCEL=kvm timeout 180 ./x86/run ./x86/vmx.flat \\\n  -append 'EPT_A/D_disabled vmx_nmi_window_test vmx_guest_state_area_test')",
    "(cd /tmp/kvm-unit-tests && ACCEL=kvm timeout 180 ./x86/run ./x86/xsave.flat)",
).replace(
    "/tmp/daybreak-vmx-tests.log", "/tmp/daybreak-xsave-tests.log"
).replace(
    "DAYBREAK_VMX_TEST_LOG=", "DAYBREAK_XSAVE_TEST_LOG="
).replace(
    "DAYBREAK_VMX_TEST_RC=", "DAYBREAK_XSAVE_TEST_RC="
).replace(
    "DAYBREAK_EXPLORATORY_VMX=PASS", "DAYBREAK_EXPLORATORY_XSAVE=PASS"
)
AWS_KVM_EXPLORATORY_XSAVE_USER_DATA = AWS_KVM_EXPLORATORY_XSAVE_USER_DATA.replace(
    "./x86/vmx.flat", "./x86/xsave.flat"
).replace(
    "-cpu host -append 'EPT_A/D_disabled vmx_nmi_window_test vmx_guest_state_area_test'",
    "-cpu host",
)

# These are AWS-only build/feature gates for queued candidates.  They do not
# decide a vulnerability and intentionally self-delete with the instance.
AWS_KVM_XFD_PREFLIGHT_USER_DATA = AWS_KVM_EXPLORATORY_XSAVE_USER_DATA.replace(
    "DAYBREAK_STAGE=exploratory-xsave", "DAYBREAK_STAGE=candidate-xfd-preflight"
).replace(
    "printf 'DAYBREAK_XSAVE_UNAME='; uname -r",
    "printf 'DAYBREAK_XSAVE_UNAME='; uname -r\n"
    "if grep -qw xfd /proc/cpuinfo; then echo 'DAYBREAK_XFD_FEATURE=available'; "
    "else echo 'DAYBREAK_XFD_FEATURE=unavailable'; fi",
).replace(
    "DAYBREAK_EXPLORATORY_XSAVE=PASS", "DAYBREAK_XFD_PREFLIGHT=PASS",
)
AWS_KVM_XSAVE_BOUNDARY_PREFLIGHT_USER_DATA = AWS_KVM_EXPLORATORY_XSAVE_USER_DATA.replace(
    "DAYBREAK_STAGE=exploratory-xsave", "DAYBREAK_STAGE=candidate-xsave-boundary-preflight"
).replace(
    "DAYBREAK_EXPLORATORY_XSAVE=PASS", "DAYBREAK_XSAVE_BOUNDARY_PREFLIGHT=PASS",
)

_CANDIDATE_VMX_EPT_NMI_PATCH = (
    POC_HARNESS_ROOT / "poc-2de819924f1a43bd.patch"
).read_text(encoding="utf-8")
AWS_KVM_CANDIDATE_VMX_EPT_NMI_USER_DATA = AWS_KVM_EXPLORATORY_VMX_USER_DATA.replace(
    "DAYBREAK_STAGE=exploratory-vmx", "DAYBREAK_STAGE=candidate-vmx-ept-nmi"
).replace(
    "git -C /tmp/kvm-unit-tests checkout -q --detach FETCH_HEAD",
    "git -C /tmp/kvm-unit-tests checkout -q --detach FETCH_HEAD\n"
    "cat >/tmp/daybreak-candidate.patch <<'DAYBREAK_CANDIDATE_PATCH'\n"
    + _CANDIDATE_VMX_EPT_NMI_PATCH
    + "DAYBREAK_CANDIDATE_PATCH\n"
    "git -C /tmp/kvm-unit-tests apply --check /tmp/daybreak-candidate.patch\n"
    "git -C /tmp/kvm-unit-tests apply /tmp/daybreak-candidate.patch\n"
    "echo 'DAYBREAK_CANDIDATE_PATCH_APPLIED=1'",
).replace(
    "-cpu host -append 'EPT_A/D_disabled vmx_nmi_window_test vmx_guest_state_area_test'",
    "-cpu host -append 'daybreak_ept_failed_entry_nmi_trigger "
    "daybreak_ept_failed_entry_nmi_control_no_nmi "
    "daybreak_ept_failed_entry_nmi_control_valid_entry'",
).replace(
    "DAYBREAK_EXPLORATORY_VMX=PASS",
    "DAYBREAK_CANDIDATE_TRIGGER_AND_CONTROLS=PASS",
)
_candidate_single_run = """set +e
(cd /tmp/kvm-unit-tests && ACCEL=kvm timeout 180 ./x86/run ./x86/vmx.flat \\
  -cpu host -append 'daybreak_ept_failed_entry_nmi_trigger daybreak_ept_failed_entry_nmi_control_no_nmi daybreak_ept_failed_entry_nmi_control_valid_entry') \\
  2>&1 | tee /tmp/daybreak-vmx-tests.log
test_rc=${PIPESTATUS[0]}
set -e"""
_candidate_two_runs = """test_rc=0
for round in 1 2; do
  echo "DAYBREAK_CANDIDATE_ROUND=${round}:START"
  set +e
  (cd /tmp/kvm-unit-tests && ACCEL=kvm timeout 180 ./x86/run ./x86/vmx.flat \\
    -cpu host -append 'daybreak_ept_failed_entry_nmi_trigger daybreak_ept_failed_entry_nmi_control_no_nmi daybreak_ept_failed_entry_nmi_control_valid_entry') \\
    2>&1 | tee -a /tmp/daybreak-vmx-tests.log
  round_rc=${PIPESTATUS[0]}
  set -e
  echo "DAYBREAK_CANDIDATE_ROUND=${round}:RC=${round_rc}"
  if test "${round_rc}" -ne 0; then test_rc=${round_rc}; fi
done
test "$(grep -Fc 'NMI delivered expected count (actual 1)' /tmp/daybreak-vmx-tests.log)" -ge 4
test "$(grep -Fc 'NMI delivered expected count (actual 0)' /tmp/daybreak-vmx-tests.log)" -ge 2
echo 'DAYBREAK_CANDIDATE_TWO_ROUNDS=PASS'"""
if _candidate_single_run not in AWS_KVM_CANDIDATE_VMX_EPT_NMI_USER_DATA:
    raise RuntimeError("Candidate workload template no longer matches its bounded runner.")
AWS_KVM_CANDIDATE_VMX_EPT_NMI_USER_DATA = (
    AWS_KVM_CANDIDATE_VMX_EPT_NMI_USER_DATA.replace(
        _candidate_single_run, _candidate_two_runs,
    )
)

_ROLLBACK_NMI_SOURCE = (
    POC_HARNESS_ROOT / "poc-671d7dd2921c42dc.c.inc"
).read_text(encoding="utf-8")
AWS_KVM_CANDIDATE_VMX_ROLLBACK_NMI_USER_DATA = AWS_KVM_EXPLORATORY_VMX_USER_DATA.replace(
    "DAYBREAK_STAGE=exploratory-vmx", "DAYBREAK_STAGE=candidate-vmx-rollback-nmi"
).replace(
    "git -C /tmp/kvm-unit-tests checkout -q --detach FETCH_HEAD",
    "git -C /tmp/kvm-unit-tests checkout -q --detach FETCH_HEAD\n"
    "cat >/tmp/daybreak-rollback-nmi.inc <<'DAYBREAK_ROLLBACK_SOURCE'\n"
    + _ROLLBACK_NMI_SOURCE
    + "DAYBREAK_ROLLBACK_SOURCE\n"
    "python3 - <<'DAYBREAK_INSERT_ROLLBACK'\n"
    "from pathlib import Path\n"
    "path = Path('/tmp/kvm-unit-tests/x86/vmx_tests.c')\n"
    "text = path.read_text()\n"
    "body = Path('/tmp/daybreak-rollback-nmi.inc').read_text()\n"
    "anchor = 'static void vmx_intr_window_test_guest(void)'\n"
    "registry = '\\tTEST(vmx_nmi_window_test),'\n"
    "assert text.count(anchor) == text.count(registry) == 1\n"
    "text = text.replace(anchor, body + '\\n' + anchor)\n"
    "text = text.replace(registry, registry + '\\n\\tTEST(daybreak_failed_entry_nmi_trigger),"
    "\\n\\tTEST(daybreak_failed_entry_nmi_control_no_event),"
    "\\n\\tTEST(daybreak_failed_entry_nmi_control_valid_entry),')\n"
    "path.write_text(text)\n"
    "DAYBREAK_INSERT_ROLLBACK\n"
    "git -C /tmp/kvm-unit-tests diff --check\n"
    "echo 'DAYBREAK_CANDIDATE_SOURCE_INSTALLED=1'",
).replace(
    "-cpu host -append 'EPT_A/D_disabled vmx_nmi_window_test vmx_guest_state_area_test'",
    "-cpu host -append 'daybreak_failed_entry_nmi_trigger "
    "daybreak_failed_entry_nmi_control_no_event "
    "daybreak_failed_entry_nmi_control_valid_entry'",
).replace(
    "DAYBREAK_EXPLORATORY_VMX=PASS", "DAYBREAK_CANDIDATE_ROLLBACK_NMI=PASS",
)
_rollback_test_names = (
    "daybreak_failed_entry_nmi_trigger "
    "daybreak_failed_entry_nmi_control_no_event "
    "daybreak_failed_entry_nmi_control_valid_entry"
)
_rollback_single_run = _candidate_single_run.replace(
    "daybreak_ept_failed_entry_nmi_trigger daybreak_ept_failed_entry_nmi_control_no_nmi "
    "daybreak_ept_failed_entry_nmi_control_valid_entry", _rollback_test_names,
)
_rollback_two_runs = _candidate_two_runs.replace(
    "daybreak_ept_failed_entry_nmi_trigger daybreak_ept_failed_entry_nmi_control_no_nmi "
    "daybreak_ept_failed_entry_nmi_control_valid_entry", _rollback_test_names,
).replace(
    "echo 'DAYBREAK_CANDIDATE_TWO_ROUNDS=PASS'",
    "test \"$(grep -Fc 'invalid interruptibility rejected at VM-entry' "
    "/tmp/daybreak-vmx-tests.log)\" -ge 4\n"
    "echo 'DAYBREAK_CANDIDATE_TWO_ROUNDS=PASS'",
)
if _rollback_single_run not in AWS_KVM_CANDIDATE_VMX_ROLLBACK_NMI_USER_DATA:
    raise RuntimeError("Rollback NMI workload template no longer matches its bounded runner.")
AWS_KVM_CANDIDATE_VMX_ROLLBACK_NMI_USER_DATA = (
    AWS_KVM_CANDIDATE_VMX_ROLLBACK_NMI_USER_DATA.replace(_rollback_single_run, _rollback_two_runs)
)

WORKLOAD_USER_DATA = {
    "control": AWS_KVM_USER_DATA,
    "archive-preflight": AWS_KVM_ARCHIVE_PREFLIGHT_USER_DATA,
    "target-boot-control": AWS_KVM_TARGET_BOOT_CONTROL_USER_DATA,
    "exploratory-vmx": AWS_KVM_EXPLORATORY_VMX_USER_DATA,
    "exploratory-xsave": AWS_KVM_EXPLORATORY_XSAVE_USER_DATA,
    "candidate-xfd-preflight": AWS_KVM_XFD_PREFLIGHT_USER_DATA,
    "candidate-xsave-boundary-preflight": AWS_KVM_XSAVE_BOUNDARY_PREFLIGHT_USER_DATA,
    "candidate-vmx-ept-nmi": AWS_KVM_CANDIDATE_VMX_EPT_NMI_USER_DATA,
    "candidate-vmx-rollback-nmi": AWS_KVM_CANDIDATE_VMX_ROLLBACK_NMI_USER_DATA,
}


def rollback_nmi_matrix_passed(output: str) -> bool:
    """Check the complete bounded matrix using end-of-console evidence.

    EC2 console output is tail-bounded, so an early source-install marker can
    disappear even when the compiled, named tests ran. The pinned user-data
    hash in the receipt independently binds the injected source.
    """
    required = (
        "Test suite: daybreak_failed_entry_nmi_trigger",
        "Test suite: daybreak_failed_entry_nmi_control_no_event",
        "Test suite: daybreak_failed_entry_nmi_control_valid_entry",
        "DAYBREAK_CANDIDATE_ROUND=1:RC=0",
        "DAYBREAK_CANDIDATE_ROUND=2:RC=0",
        "DAYBREAK_CANDIDATE_TWO_ROUNDS=PASS",
        "DAYBREAK_CANDIDATE_ROLLBACK_NMI=PASS",
        "DAYBREAK_RESULT=PASS",
        "DAYBREAK_COMPLETE=1",
    )
    return all(item in output for item in required) and "FAIL:" not in output


class WorkflowBlocked(RuntimeError):
    """A safety or readiness gate prevented launch."""


def _local_name(element: ET.Element) -> str:
    return element.tag.rsplit("}", 1)[-1]


def _child(element: ET.Element, name: str) -> ET.Element | None:
    return next((node for node in element if _local_name(node) == name), None)


def _text(element: ET.Element, name: str, default: str = "") -> str:
    node = _child(element, name)
    return default if node is None else str(node.text or default)


def _items(element: ET.Element, container: str) -> list[ET.Element]:
    parent = _child(element, container)
    return [] if parent is None else [node for node in parent if _local_name(node) == "item"]


def _descendant(element: ET.Element, name: str) -> str:
    return next((str(node.text or "") for node in element.iter() if _local_name(node) == name), "")


def _bool(value: str) -> bool:
    return value.casefold() == "true"


def _validate_id(kind: str, value: str) -> str:
    pattern = ID_PATTERNS[kind]
    if not pattern.fullmatch(value):
        raise WorkflowBlocked(f"AWS returned an invalid {kind.replace('_', ' ')} identifier.")
    return value


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _request_hash(params: dict[str, str]) -> str:
    canonical = "&".join(f"{key}={params[key]}" for key in sorted(params) if key != "DryRun")
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AWSKVMPlan:
    region: str
    instance_type: str
    image_id: str
    image_root_device: str
    availability_zone: str
    subnet_id: str
    security_group_id: str
    vpc_id: str
    hourly_usd: float
    vcpus: int
    client_token: str
    name: str
    nested_virtualization: bool = True
    workload: str = "control"

    def validate(self) -> "AWSKVMPlan":
        if self.region != REGION:
            raise WorkflowBlocked(f"The reviewed workflow is restricted to {REGION}.")
        if self.instance_type not in APPROVED_INSTANCE_TYPES:
            raise WorkflowBlocked("The selected EC2 instance type is not approved.")
        if not self.nested_virtualization:
            raise WorkflowBlocked("Nested virtualization must be explicitly enabled.")
        _validate_id("ami", self.image_id)
        _validate_id("subnet", self.subnet_id)
        _validate_id("security_group", self.security_group_id)
        _validate_id("vpc", self.vpc_id)
        if not re.fullmatch(r"us-east-1[a-z]", self.availability_zone):
            raise WorkflowBlocked("The selected availability zone is invalid.")
        if not re.fullmatch(r"/dev/[A-Za-z0-9._/-]{1,60}", self.image_root_device):
            raise WorkflowBlocked("The selected AMI root device is invalid.")
        if not re.fullmatch(r"[A-Za-z0-9-]{16,64}", self.client_token):
            raise WorkflowBlocked("The EC2 client token is invalid.")
        if not re.fullmatch(r"daybreak-kvm-[0-9]{8}t[0-9]{6}z", self.name):
            raise WorkflowBlocked("The instance name is invalid.")
        if not (0 < self.hourly_usd <= 100 and 1 <= self.vcpus <= 512):
            raise WorkflowBlocked("The selected price or vCPU count is invalid.")
        if self.workload not in WORKLOAD_USER_DATA:
            raise WorkflowBlocked("The selected AWS KVM workload is not approved.")
        if len(WORKLOAD_USER_DATA[self.workload].encode("utf-8")) > MAX_USER_DATA_BYTES:
            raise WorkflowBlocked("AWS KVM user data exceeds 16 KiB.")
        return self

    def query_params(self, *, dry_run: bool = False) -> dict[str, str]:
        self.validate()
        params = {
            "ImageId": self.image_id,
            "InstanceType": self.instance_type,
            "MinCount": "1",
            "MaxCount": "1",
            "ClientToken": self.client_token,
            "UserData": base64.b64encode(
                WORKLOAD_USER_DATA[self.workload].encode("utf-8")
            ).decode("ascii"),
            "InstanceInitiatedShutdownBehavior": "terminate",
            "DisableApiTermination": "false",
            "MetadataOptions.HttpEndpoint": "enabled",
            "MetadataOptions.HttpTokens": "required",
            "MetadataOptions.HttpPutResponseHopLimit": "1",
            "CpuOptions.NestedVirtualization": "enabled",
            "NetworkInterface.1.DeviceIndex": "0",
            "NetworkInterface.1.SubnetId": self.subnet_id,
            "NetworkInterface.1.SecurityGroupId.1": self.security_group_id,
            "NetworkInterface.1.AssociatePublicIpAddress": "true",
            "BlockDeviceMapping.1.DeviceName": self.image_root_device,
            "BlockDeviceMapping.1.Ebs.VolumeSize": "24",
            "BlockDeviceMapping.1.Ebs.VolumeType": "gp3",
            "BlockDeviceMapping.1.Ebs.Encrypted": "true",
            "BlockDeviceMapping.1.Ebs.DeleteOnTermination": "true",
            "TagSpecification.1.ResourceType": "instance",
            "TagSpecification.1.Tag.1.Key": "ManagedBy",
            "TagSpecification.1.Tag.1.Value": TAG_MANAGED_BY,
            "TagSpecification.1.Tag.2.Key": "Purpose",
            "TagSpecification.1.Tag.2.Value": TAG_PURPOSE,
            "TagSpecification.1.Tag.3.Key": "Name",
            "TagSpecification.1.Tag.3.Value": self.name,
            "TagSpecification.2.ResourceType": "volume",
            "TagSpecification.2.Tag.1.Key": "ManagedBy",
            "TagSpecification.2.Tag.1.Value": TAG_MANAGED_BY,
            "TagSpecification.2.Tag.2.Key": "Purpose",
            "TagSpecification.2.Tag.2.Value": TAG_PURPOSE,
            "TagSpecification.2.Tag.3.Key": "Name",
            "TagSpecification.2.Tag.3.Value": self.name,
        }
        if dry_run:
            params["DryRun"] = "true"
        return params

    def safe_summary(self) -> dict[str, Any]:
        params = self.query_params()
        return {
            "region": self.region,
            "availability_zone": self.availability_zone,
            "instance_type": self.instance_type,
            "image_id": self.image_id,
            "subnet_id": self.subnet_id,
            "security_group_id": self.security_group_id,
            "vpc_id": self.vpc_id,
            "hourly_usd": self.hourly_usd,
            "vcpus": self.vcpus,
            "nested_virtualization": "enabled",
            "workload": self.workload,
            "volume": {"type": "gp3", "gib": 24, "encrypted": True},
            "inbound_rules": 0,
            "public_ip_for_outbound_only": True,
            "shutdown_behavior": "terminate",
            "imds_v2_required": True,
            "user_data_sha256": hashlib.sha256(
                WORKLOAD_USER_DATA[self.workload].encode()
            ).hexdigest(),
            "request_sha256": _request_hash(params),
            "client_token_sha256": hashlib.sha256(self.client_token.encode()).hexdigest(),
        }


def _ec2_pages(
    client: AWSClient,
    action: str,
    params: dict[str, str] | None = None,
    *,
    max_pages: int = 20,
) -> Iterable[ET.Element]:
    request = dict(params or {})
    for _ in range(max_pages):
        root = client.ec2_query(action, request)
        yield root
        token = _descendant(root, "nextToken")
        if not token:
            return
        if len(token) > 4096:
            raise WorkflowBlocked(f"{action} returned an invalid pagination token.")
        request["NextToken"] = token
    raise WorkflowBlocked(f"{action} exceeded the {max_pages}-page safety limit.")


def _parse_instances(pages: Iterable[ET.Element]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for root in pages:
        for reservations in (node for node in root.iter() if _local_name(node) == "reservationSet"):
            for reservation in [node for node in reservations if _local_name(node) == "item"]:
                for instance in _items(reservation, "instancesSet"):
                    tags = {
                        _text(tag, "key"): _text(tag, "value")
                        for tag in _items(instance, "tagSet")
                        if _text(tag, "key")
                    }
                    state_node = _child(instance, "instanceState")
                    result.append({
                        "instance_id": _text(instance, "instanceId"),
                        "instance_type": _text(instance, "instanceType"),
                        "state": "" if state_node is None else _text(state_node, "name"),
                        "lifecycle": _text(instance, "instanceLifecycle"),
                        "client_token": _text(instance, "clientToken"),
                        "tags": tags,
                    })
    return result


def _instance_type_info(client: AWSClient, names: Iterable[str]) -> dict[str, int]:
    unique = sorted({name for name in names if re.fullmatch(r"[a-z0-9.]{2,40}", name)})
    if len(unique) > 100:
        raise WorkflowBlocked("More than 100 active instance types prevented bounded quota accounting.")
    if not unique:
        return {}
    params = {f"InstanceType.{index}": name for index, name in enumerate(unique, 1)}
    result: dict[str, int] = {}
    for root in _ec2_pages(client, "DescribeInstanceTypes", params):
        for container in (node for node in root.iter() if _local_name(node) == "instanceTypeSet"):
            for item in [node for node in container if _local_name(node) == "item"]:
                name = _text(item, "instanceType")
                vcpu_info = _child(item, "vCpuInfo")
                raw = "" if vcpu_info is None else _text(vcpu_info, "defaultVCpus")
                if name and raw.isdigit():
                    result[name] = int(raw)
    return result


def _nested_virtualization_types(client: AWSClient, names: Iterable[str]) -> set[str]:
    """Return types whose live EC2 metadata advertises nested virtualization."""
    unique = sorted({name for name in names if re.fullmatch(r"[a-z0-9.]{2,40}", name)})
    if not unique:
        return set()
    params = {f"InstanceType.{index}": name for index, name in enumerate(unique, 1)}
    result: set[str] = set()
    for root in _ec2_pages(client, "DescribeInstanceTypes", params):
        for container in (node for node in root.iter() if _local_name(node) == "instanceTypeSet"):
            for item in [node for node in container if _local_name(node) == "item"]:
                processor = _child(item, "processorInfo")
                features = set()
                if processor is not None:
                    features = {
                        str(feature.text or "").strip()
                        for feature in _items(processor, "supportedFeatures")
                    }
                if "nested-virtualization" in features:
                    result.add(_text(item, "instanceType"))
    return result


def _hourly_linux_price(document: dict[str, Any], instance_type: str) -> float | None:
    prices: list[float] = []
    for encoded in document.get("PriceList", []):
        if not isinstance(encoded, str) or len(encoded) > 2 * 1024 * 1024:
            continue
        try:
            product = json.loads(encoded)
        except ValueError:
            continue
        attributes = product.get("product", {}).get("attributes", {})
        if attributes.get("instanceType") != instance_type:
            continue
        for offer in product.get("terms", {}).get("OnDemand", {}).values():
            for dimension in offer.get("priceDimensions", {}).values():
                if dimension.get("unit") != "Hrs" or str(dimension.get("beginRange")) != "0":
                    continue
                try:
                    value = float(dimension.get("pricePerUnit", {}).get("USD", ""))
                except (TypeError, ValueError):
                    continue
                if value > 0:
                    prices.append(value)
    return min(prices) if prices else None


def _pricing_request(instance_type: str) -> dict[str, Any]:
    filters = {
        "instanceType": instance_type,
        "location": "US East (N. Virginia)",
        "operatingSystem": "Linux",
        "tenancy": "Shared",
        "preInstalledSw": "NA",
        "capacitystatus": "Used",
    }
    return {
        "ServiceCode": "AmazonEC2",
        "FormatVersion": "aws_v1",
        "MaxResults": 100,
        "Filters": [
            {"Type": "TERM_MATCH", "Field": field, "Value": value}
            for field, value in filters.items()
        ],
    }


def _default_vpc(client: AWSClient) -> dict[str, str] | None:
    params = {"Filter.1.Name": "is-default", "Filter.1.Value.1": "true"}
    for root in _ec2_pages(client, "DescribeVpcs", params):
        for container in (node for node in root.iter() if _local_name(node) == "vpcSet"):
            for item in [node for node in container if _local_name(node) == "item"]:
                if _text(item, "state") == "available" and _bool(_text(item, "isDefault")):
                    return {"vpc_id": _validate_id("vpc", _text(item, "vpcId"))}
    return None


def _subnets(client: AWSClient, vpc_id: str) -> list[dict[str, Any]]:
    params = {
        "Filter.1.Name": "vpc-id", "Filter.1.Value.1": vpc_id,
        "Filter.2.Name": "state", "Filter.2.Value.1": "available",
    }
    result: list[dict[str, Any]] = []
    for root in _ec2_pages(client, "DescribeSubnets", params):
        for container in (node for node in root.iter() if _local_name(node) == "subnetSet"):
            for item in [node for node in container if _local_name(node) == "item"]:
                raw_available = _text(item, "availableIpAddressCount", "0")
                result.append({
                    "subnet_id": _validate_id("subnet", _text(item, "subnetId")),
                    "availability_zone": _text(item, "availabilityZone"),
                    "default_for_az": _bool(_text(item, "defaultForAz")),
                    "map_public_ip": _bool(_text(item, "mapPublicIpOnLaunch")),
                    "available_ips": int(raw_available) if raw_available.isdigit() else 0,
                })
    return result


def _public_subnet_ids(client: AWSClient, vpc_id: str, subnets: list[dict[str, Any]]) -> set[str]:
    params = {"Filter.1.Name": "vpc-id", "Filter.1.Value.1": vpc_id}
    explicit: dict[str, bool] = {}
    main_public = False
    for root in _ec2_pages(client, "DescribeRouteTables", params):
        for container in (node for node in root.iter() if _local_name(node) == "routeTableSet"):
            for table in [node for node in container if _local_name(node) == "item"]:
                public = any(
                    _text(route, "destinationCidrBlock") == "0.0.0.0/0"
                    and _text(route, "gatewayId").startswith("igw-")
                    and _text(route, "state", "active") == "active"
                    for route in _items(table, "routeSet")
                )
                for association in _items(table, "associationSet"):
                    subnet_id = _text(association, "subnetId")
                    if subnet_id:
                        explicit[subnet_id] = public
                    elif _bool(_text(association, "main")):
                        main_public = public
    return {
        subnet["subnet_id"] for subnet in subnets
        if explicit.get(subnet["subnet_id"], main_public)
    }


def _has_attached_igw(client: AWSClient, vpc_id: str) -> bool:
    params = {"Filter.1.Name": "attachment.vpc-id", "Filter.1.Value.1": vpc_id}
    for root in _ec2_pages(client, "DescribeInternetGateways", params):
        for container in (node for node in root.iter() if _local_name(node) == "internetGatewaySet"):
            if any(_local_name(node) == "item" for node in container):
                return True
    return False


def _zero_ingress_group(
    client: AWSClient,
    vpc_id: str,
    preferred_group_id: str = "",
) -> dict[str, str] | None:
    params = {"Filter.1.Name": "vpc-id", "Filter.1.Value.1": vpc_id}
    candidates: list[dict[str, str]] = []
    for root in _ec2_pages(client, "DescribeSecurityGroups", params):
        for container in (node for node in root.iter() if _local_name(node) == "securityGroupInfo"):
            for group in [node for node in container if _local_name(node) == "item"]:
                if _items(group, "ipPermissions"):
                    continue
                egress = _items(group, "ipPermissionsEgress")
                allows_https_path = any(
                    _text(rule, "ipProtocol") == "-1"
                    and any(_text(cidr, "cidrIp") == "0.0.0.0/0" for cidr in _items(rule, "ipRanges"))
                    for rule in egress
                )
                if allows_https_path:
                    candidates.append({
                        "group_id": _validate_id("security_group", _text(group, "groupId")),
                        "group_name": _text(group, "groupName")[:255],
                    })
    return sorted(
        candidates,
        key=lambda row: (
            bool(preferred_group_id) and row["group_id"] != preferred_group_id,
            row["group_name"] == "default",
            row["group_id"],
        ),
    )[0] if candidates else None


def _create_temporary_security_group(
    client: AWSClient,
    vpc_id: str,
    *,
    name: str,
) -> dict[str, Any]:
    """Create one tagged SG; new groups have no ingress and default all egress."""
    _validate_id("vpc", vpc_id)
    if not re.fullmatch(r"daybreak-kvm-[0-9]{8}t[0-9]{6}z(?:-[0-9a-f]{6})?-sg", name):
        raise WorkflowBlocked("Temporary security-group name is invalid.")
    params = {
        "GroupName": name,
        "GroupDescription": "Temporary zero-ingress Daybreak nested-KVM control",
        "VpcId": vpc_id,
        "TagSpecification.1.ResourceType": "security-group",
        "TagSpecification.1.Tag.1.Key": "ManagedBy",
        "TagSpecification.1.Tag.1.Value": TAG_MANAGED_BY,
        "TagSpecification.1.Tag.2.Key": "Purpose",
        "TagSpecification.1.Tag.2.Value": TAG_PURPOSE,
        "TagSpecification.1.Tag.3.Key": "Name",
        "TagSpecification.1.Tag.3.Value": name,
    }
    root = client.ec2_query("CreateSecurityGroup", params)
    group_id = _validate_id("security_group", _descendant(root, "groupId"))
    try:
        for _ in range(10):
            candidate = _zero_ingress_group(client, vpc_id, group_id)
            if candidate is not None and candidate["group_id"] == group_id:
                return {
                    "group_id": group_id,
                    "group_name": name,
                    "vpc_id": vpc_id,
                    "zero_ingress_verified": True,
                    "created_at": _utc_now(),
                }
            time.sleep(2)
    except BaseException as exc:
        cleanup = _delete_temporary_security_group(client, group_id)
        if not cleanup["verified_deleted"]:
            raise WorkflowBlocked(
                "Temporary security-group verification failed and cleanup was not confirmed: "
                + cleanup["error"]
            ) from exc
        raise
    cleanup = _delete_temporary_security_group(client, group_id)
    if not cleanup["verified_deleted"]:
        raise WorkflowBlocked(
            "The temporary security group failed verification and cleanup was not confirmed: "
            + cleanup["error"]
        )
    raise WorkflowBlocked("The temporary security group could not be verified as zero-ingress.")


def _delete_temporary_security_group(
    client: AWSClient,
    group_id: str,
    *,
    timeout_seconds: int = 300,
) -> dict[str, Any]:
    """Delete and verify one known temporary SG after ENI teardown."""
    _validate_id("security_group", group_id)
    deadline = time.monotonic() + timeout_seconds
    last_error = ""
    requested = False
    while time.monotonic() < deadline:
        try:
            client.ec2_query("DeleteSecurityGroup", {"GroupId": group_id})
            requested = True
        except AWSError as exc:
            if exc.code == "InvalidGroup.NotFound":
                return {
                    "group_id": group_id,
                    "delete_requested": requested,
                    "verified_deleted": True,
                    "error": "",
                }
            last_error = str(exc)[:600]
            if exc.code != "DependencyViolation":
                break
        try:
            client.ec2_query("DescribeSecurityGroups", {"GroupId.1": group_id})
        except AWSError as exc:
            if exc.code == "InvalidGroup.NotFound":
                return {
                    "group_id": group_id,
                    "delete_requested": True,
                    "verified_deleted": True,
                    "error": "",
                }
            last_error = str(exc)[:600]
        time.sleep(5)
    return {
        "group_id": group_id,
        "delete_requested": requested,
        "verified_deleted": False,
        "error": last_error or "Security-group deletion did not reach a verified terminal state.",
    }


def _offerings(client: AWSClient) -> set[tuple[str, str]]:
    params = {
        "LocationType": "availability-zone",
        "Filter.1.Name": "instance-type",
        **{
            f"Filter.1.Value.{index}": value
            for index, value in enumerate(APPROVED_INSTANCE_TYPES, 1)
        },
    }
    result: set[tuple[str, str]] = set()
    for root in _ec2_pages(client, "DescribeInstanceTypeOfferings", params):
        for container in (node for node in root.iter() if _local_name(node) == "instanceTypeOfferingSet"):
            for item in [node for node in container if _local_name(node) == "item"]:
                result.add((_text(item, "instanceType"), _text(item, "location")))
    return result


def _latest_ubuntu_ami(client: AWSClient) -> dict[str, str] | None:
    params = {
        "Owner.1": UBUNTU_OWNER_ID,
        "Filter.1.Name": "name",
        "Filter.1.Value.1": "ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*",
        "Filter.2.Name": "architecture", "Filter.2.Value.1": "x86_64",
        "Filter.3.Name": "root-device-type", "Filter.3.Value.1": "ebs",
        "Filter.4.Name": "virtualization-type", "Filter.4.Value.1": "hvm",
        "Filter.5.Name": "state", "Filter.5.Value.1": "available",
    }
    images: list[dict[str, str]] = []
    for root in _ec2_pages(client, "DescribeImages", params):
        for container in (node for node in root.iter() if _local_name(node) == "imagesSet"):
            for item in [node for node in container if _local_name(node) == "item"]:
                if _text(item, "imageOwnerId") != UBUNTU_OWNER_ID:
                    continue
                image_id = _validate_id("ami", _text(item, "imageId"))
                images.append({
                    "image_id": image_id,
                    "name": _text(item, "name")[:255],
                    "creation_date": _text(item, "creationDate")[:80],
                    "root_device": _text(item, "rootDeviceName"),
                })
    return max(images, key=lambda row: (row["creation_date"], row["image_id"])) if images else None


def discover(
    client: AWSClient,
    *,
    max_hourly_usd: float = DEFAULT_MAX_HOURLY_USD,
    preferred_security_group_id: str = "",
) -> tuple[dict[str, Any], AWSKVMPlan | None]:
    """Discover every launch prerequisite and return a fail-closed receipt."""
    if client.region != REGION:
        raise WorkflowBlocked(f"Saved AWS region must be {REGION} for the reviewed policy.")
    if not (0.01 <= max_hourly_usd <= 10.0):
        raise WorkflowBlocked("The hourly price ceiling must be between $0.01 and $10.00.")

    blockers: list[str] = []
    identity = client.identity()
    account = identity.get("account", "")
    if not re.fullmatch(r"[0-9]{12}", account):
        raise WorkflowBlocked("AWS returned an invalid account identifier.")

    active_params = {
        "Filter.1.Name": "instance-state-name",
        "Filter.1.Value.1": "pending",
        "Filter.1.Value.2": "running",
        "Filter.1.Value.3": "stopping",
        "Filter.1.Value.4": "stopped",
        "Filter.1.Value.5": "shutting-down",
    }
    active_instances = _parse_instances(_ec2_pages(client, "DescribeInstances", active_params))
    managed = [
        row for row in active_instances
        if row["tags"].get("ManagedBy") == TAG_MANAGED_BY
        and row["tags"].get("Purpose") == TAG_PURPOSE
    ]
    if managed:
        blockers.append("A prior active Daybreak KVM instance must be cleaned up first.")

    running_on_demand = [
        row for row in active_instances
        if row["state"] in {"pending", "running"} and row["lifecycle"] != "spot"
    ]
    type_names = {row["instance_type"] for row in running_on_demand} | set(APPROVED_INSTANCE_TYPES)
    vcpus_by_type = _instance_type_info(client, type_names)
    nested_types = _nested_virtualization_types(client, APPROVED_INSTANCE_TYPES)
    missing_types = sorted(type_names - set(vcpus_by_type))
    if missing_types:
        blockers.append("vCPU accounting was incomplete for active or approved instance types.")
    if set(APPROVED_INSTANCE_TYPES) - nested_types:
        blockers.append("Live EC2 metadata did not advertise nested virtualization for the approved type.")
    used_vcpus = sum(vcpus_by_type.get(row["instance_type"], 0) for row in running_on_demand)

    quota_value: float | None = None
    try:
        quota_doc = client.json_api("servicequotas", "GetServiceQuota", {
            "ServiceCode": "ec2", "QuotaCode": STANDARD_VCPU_QUOTA_CODE,
        })
        quota_value = float(quota_doc.get("Quota", {}).get("Value"))
        if quota_value <= 0:
            raise ValueError
    except (AWSError, TypeError, ValueError):
        blockers.append("The Standard On-Demand vCPU service quota could not be established.")

    prices: dict[str, float] = {}
    for instance_type in APPROVED_INSTANCE_TYPES:
        try:
            value = _hourly_linux_price(
                client.json_api("pricing", "GetProducts", _pricing_request(instance_type)),
                instance_type,
            )
        except AWSError:
            value = None
        if value is None:
            blockers.append(f"Current On-Demand pricing could not be established for {instance_type}.")
        else:
            prices[instance_type] = value

    vpc = _default_vpc(client)
    if vpc is None:
        blockers.append("No available default VPC was found.")
        vpc_id = ""
        subnet_rows: list[dict[str, Any]] = []
        public_subnets: set[str] = set()
        security_group = None
        igw = False
    else:
        vpc_id = vpc["vpc_id"]
        subnet_rows = _subnets(client, vpc_id)
        public_subnets = _public_subnet_ids(client, vpc_id, subnet_rows)
        security_group = _zero_ingress_group(client, vpc_id, preferred_security_group_id)
        igw = _has_attached_igw(client, vpc_id)
        if not igw:
            blockers.append("The default VPC has no attached internet gateway.")
        if security_group is None:
            blockers.append(NO_SECURITY_GROUP_BLOCKER)

    offerings = _offerings(client)
    image = _latest_ubuntu_ami(client)
    if image is None:
        blockers.append("No current trusted Canonical Ubuntu 24.04 amd64 gp3 AMI was found.")

    viable: list[tuple[float, str, dict[str, Any]]] = []
    minimum_approved_vcpus = min(
        (vcpus_by_type[name] for name in APPROVED_INSTANCE_TYPES if name in vcpus_by_type),
        default=None,
    )
    if (
        quota_value is not None
        and minimum_approved_vcpus is not None
        and used_vcpus + minimum_approved_vcpus > quota_value
    ):
        blockers.append(
            f"Applied Standard On-Demand quota is {quota_value:g} vCPUs; the smallest "
            f"approved nested-KVM node needs {minimum_approved_vcpus} vCPUs."
        )
    if prices and all(value > max_hourly_usd for value in prices.values()):
        blockers.append("Every approved nested-KVM type exceeds the hourly price ceiling.")
    for instance_type in APPROVED_INSTANCE_TYPES:
        price = prices.get(instance_type)
        vcpus = vcpus_by_type.get(instance_type)
        if price is None or vcpus is None or price > max_hourly_usd:
            continue
        if instance_type not in nested_types:
            continue
        if quota_value is None or used_vcpus + vcpus > quota_value:
            continue
        for subnet in subnet_rows:
            zone = subnet["availability_zone"]
            if (
                (instance_type, zone) in offerings
                and subnet["default_for_az"]
                and subnet["map_public_ip"]
                and subnet["available_ips"] >= 1
                and subnet["subnet_id"] in public_subnets
            ):
                viable.append((price, instance_type, subnet))
    if not viable:
        blockers.append(
            "No approved nested-KVM type/zone/default-public-subnet combination passed "
            "offering, quota, feature, and price gates."
        )

    plan: AWSKVMPlan | None = None
    if not blockers and image and security_group and vpc_id:
        price, instance_type, subnet = sorted(
            viable,
            key=lambda row: (row[0], APPROVED_INSTANCE_TYPES.index(row[1]), row[2]["availability_zone"]),
        )[0]
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dt%H%M%Sz")
        plan = AWSKVMPlan(
            region=REGION,
            instance_type=instance_type,
            image_id=image["image_id"],
            image_root_device=image["root_device"],
            availability_zone=subnet["availability_zone"],
            subnet_id=subnet["subnet_id"],
            security_group_id=security_group["group_id"],
            vpc_id=vpc_id,
            hourly_usd=price,
            vcpus=vcpus_by_type[instance_type],
            client_token="daybreak-" + secrets.token_hex(16),
            name=f"daybreak-kvm-{stamp}",
        ).validate()

    receipt: dict[str, Any] = {
        "schema": SCHEMA,
        "created_at": _utc_now(),
        "stage": "discovery",
        "authorization": {
            "purpose": "Operator-owned AWS nested-virtualization KVM control",
            "scope": "Customer guest only; no AWS/Nitro/other-tenant testing",
            "workload": "Bounded /dev/kvm HLT control; no exploit or stress workload",
        },
        "identity": {"account_suffix": account[-4:], "region": client.region},
        "constraints": {
            "approved_instance_types": list(APPROVED_INSTANCE_TYPES),
            "max_hourly_usd": max_hourly_usd,
            "max_runtime_minutes": DEFAULT_MAX_RUNTIME_MINUTES,
            "exactly_one_instance": True,
            "zero_ingress": True,
            "encrypted_ebs": True,
            "shutdown_terminates": True,
        },
        "checks": {
            "active_daybreak_instances": len(managed),
            "standard_vcpu_quota": quota_value,
            "estimated_standard_vcpus_in_use": used_vcpus,
            "instance_vcpus": {key: vcpus_by_type.get(key) for key in APPROVED_INSTANCE_TYPES},
            "nested_virtualization_types": sorted(nested_types),
            "hourly_prices_usd": prices,
            "offering_count": len(offerings),
            "default_vpc": vpc_id or None,
            "default_subnet_count": len(subnet_rows),
            "public_default_subnet_count": sum(
                row["default_for_az"] and row["map_public_ip"] and row["subnet_id"] in public_subnets
                for row in subnet_rows
            ),
            "internet_gateway_attached": igw,
            "zero_ingress_security_group": None if security_group is None else security_group["group_id"],
            "ami": image,
        },
        "blockers": blockers,
        "preparable": bool(vpc_id and blockers == [NO_SECURITY_GROUP_BLOCKER]),
        "ready": not blockers and plan is not None,
        "selected_plan": None if plan is None else plan.safe_summary(),
        "next_actions": {
            "quota_request": None if (
                quota_value is None
                or minimum_approved_vcpus is None
                or used_vcpus + minimum_approved_vcpus <= quota_value
            ) else {
                "service_code": "ec2",
                "quota_code": STANDARD_VCPU_QUOTA_CODE,
                "current_value": quota_value,
                "minimum_requested_value": used_vcpus + minimum_approved_vcpus,
                "preferred_low_quota_type": min(
                    (
                        name for name in APPROVED_INSTANCE_TYPES
                        if vcpus_by_type.get(name) == minimum_approved_vcpus
                    ),
                    default="",
                ),
                "submitted": False,
                "note": "Requires explicit operator approval; Daybreak did not request an increase.",
            },
            "network": None if security_group is not None else (
                "The executable workflow can create, verify, and delete one tagged temporary "
                "zero-ingress security group after --execute approval."
            ),
        },
    }
    return receipt, plan


def exact_dry_run(client: AWSClient, plan: AWSKVMPlan) -> dict[str, Any]:
    params = plan.query_params(dry_run=True)
    result = {
        "attempted_at": _utc_now(),
        "request_sha256": _request_hash(params),
        "passed": False,
        "aws_code": "",
    }
    try:
        client.ec2_query("RunInstances", params)
    except AWSError as exc:
        result["aws_code"] = exc.code
        if exc.code == "DryRunOperation":
            result["passed"] = True
            return result
        result["failure"] = str(exc)[:600]
        return result
    result["failure"] = "AWS unexpectedly returned success for RunInstances DryRun."
    return result


def _instance_state(client: AWSClient, instance_id: str) -> str:
    try:
        rows = _parse_instances(_ec2_pages(
            client,
            "DescribeInstances",
            {"InstanceId.1": _validate_id("instance", instance_id)},
            max_pages=2,
        ))
    except AWSError as exc:
        if exc.code == "InvalidInstanceID.NotFound":
            return "not-found"
        raise
    return rows[0]["state"] if rows else "not-found"


def _instances_for_client_token(client: AWSClient, client_token: str) -> list[dict[str, Any]]:
    return _parse_instances(_ec2_pages(client, "DescribeInstances", {
        "Filter.1.Name": "client-token", "Filter.1.Value.1": client_token,
    }, max_pages=2))


def _wait_for_client_token_instance(
    client: AWSClient,
    client_token: str,
    *,
    timeout_seconds: int = 120,
) -> list[dict[str, Any]]:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            matches = _instances_for_client_token(client, client_token)
        except AWSError:
            matches = []
        if matches:
            return matches
        time.sleep(5)
    return []


def _console_output(client: AWSClient, instance_id: str) -> str:
    root = client.ec2_query("GetConsoleOutput", {
        "InstanceId": _validate_id("instance", instance_id), "Latest": "true",
    })
    encoded = _descendant(root, "output")
    if not encoded:
        return ""
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        return ""
    return raw[-1024 * 1024:].decode("utf-8", errors="replace")


def _status_checks(client: AWSClient, instance_id: str) -> dict[str, str]:
    root = client.ec2_query("DescribeInstanceStatus", {
        "InstanceId.1": _validate_id("instance", instance_id),
        "IncludeAllInstances": "true",
    })
    for container in (node for node in root.iter() if _local_name(node) == "instanceStatusSet"):
        for item in [node for node in container if _local_name(node) == "item"]:
            instance = _child(item, "instanceStatus")
            system = _child(item, "systemStatus")
            return {
                "instance": "" if instance is None else _text(instance, "status"),
                "system": "" if system is None else _text(system, "status"),
            }
    return {"instance": "", "system": ""}


def _terminate(
    client: AWSClient,
    instance_id: str,
    *,
    consistency_timeout_seconds: int = 120,
) -> dict[str, Any]:
    deadline = time.monotonic() + consistency_timeout_seconds
    last_error = ""
    while time.monotonic() < deadline:
        try:
            client.ec2_query(
                "TerminateInstances", {"InstanceId.1": _validate_id("instance", instance_id)}
            )
            return {"requested": True, "error": ""}
        except AWSError as exc:
            last_error = str(exc)[:600]
            if exc.code != "InvalidInstanceID.NotFound":
                break
            time.sleep(5)
    return {"requested": False, "error": last_error or "Termination request was not accepted."}


def _wait_terminated(
    client: AWSClient,
    instance_id: str,
    *,
    deadline: float,
    sleep: Callable[[float], None] = time.sleep,
) -> str:
    state = "unknown"
    while time.monotonic() < deadline:
        try:
            state = _instance_state(client, instance_id)
        except AWSError:
            state = "unknown"
        if state in {"terminated", "not-found"}:
            return state
        sleep(10)
    return state


def _leftovers(client: AWSClient, instance_id: str) -> dict[str, Any]:
    volumes = []
    params = {"Filter.1.Name": "attachment.instance-id", "Filter.1.Value.1": instance_id}
    for root in _ec2_pages(client, "DescribeVolumes", params, max_pages=4):
        for container in (node for node in root.iter() if _local_name(node) == "volumeSet"):
            for item in [node for node in container if _local_name(node) == "item"]:
                volumes.append({"volume_id": _text(item, "volumeId"), "state": _text(item, "status")})
    addresses = []
    for root in _ec2_pages(client, "DescribeAddresses", {
        "Filter.1.Name": "instance-id", "Filter.1.Value.1": instance_id,
    }, max_pages=2):
        for container in (node for node in root.iter() if _local_name(node) == "addressesSet"):
            addresses.extend(
                _text(item, "allocationId") or "associated-address"
                for item in container if _local_name(item) == "item"
            )
    return {
        "attached_volumes": volumes,
        "elastic_addresses": addresses,
        "created_security_groups": [],
        "created_key_pairs": [],
        "created_snapshots": [],
        "clean": not volumes and not addresses,
    }


def launch_control(
    client: AWSClient,
    plan: AWSKVMPlan,
    *,
    max_runtime_minutes: int = DEFAULT_MAX_RUNTIME_MINUTES,
    progress: Callable[[str], None] = print,
    dry_run: dict[str, Any] | None = None,
    control_file: Path | None = None,
) -> dict[str, Any]:
    if not (8 <= max_runtime_minutes <= 20):
        raise WorkflowBlocked("Runtime must remain between 8 and 20 minutes.")
    dry_run = dry_run or exact_dry_run(client, plan)
    if not dry_run["passed"]:
        raise WorkflowBlocked("Exact RunInstances DryRun did not pass: " + str(dry_run.get("failure", "rejected")))

    instance_id = ""
    output = ""
    checks = {"instance": "", "system": ""}
    launch_error = ""
    cleanup: dict[str, Any] = {"requested": False, "error": ""}
    started = time.monotonic()
    deadline = started + max_runtime_minutes * 60
    shutdown_seen_at: float | None = None
    operator_stopped = False
    live_file = (
        control_file.with_name(
            "live-" + hashlib.sha256(plan.client_token.encode()).hexdigest()[:16] + ".json"
        )
        if control_file is not None else None
    )

    def publish_live(state: str, **extra: Any) -> None:
        if live_file is None:
            return
        elapsed = time.monotonic() - started
        _atomic_private_json(live_file, {
            "schema": "daybreak.aws-kvm-live.v1",
            "state": state, "workload": plan.workload,
            "instance_id": instance_id,
            "runtime_seconds": round(elapsed, 3),
            "compute_upper_estimate_usd": round(elapsed * plan.hourly_usd / 3600, 6),
            "updated_at": _utc_now(), **extra,
        })
    progress(
        f"AWS exact DryRun passed; launching one tagged nested-KVM {plan.workload} node."
    )
    try:
        try:
            root = client.ec2_query("RunInstances", plan.query_params())
            instance_id = _descendant(root, "instanceId")
            _validate_id("instance", instance_id)
        except Exception:
            matches = _wait_for_client_token_instance(client, plan.client_token)
            if len(matches) == 1:
                instance_id = _validate_id("instance", matches[0]["instance_id"])
            else:
                raise
        progress(
            f"AWS instance accepted; waiting for bounded console-only {plan.workload} receipt."
        )
        publish_live("accepted")
        last_state = ""
        while time.monotonic() < deadline:
            if control_file is not None and control_file.exists():
                try:
                    control = json.loads(control_file.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    control = {}
                if bool(control.get("stop_requested")):
                    operator_stopped = True
                    launch_error = "Operator stop requested from Orchestra."
                    progress("AWS validator stop requested; terminating the active node.")
                    publish_live("stop-requested", operator_stopped=True)
                    break
            state = _instance_state(client, instance_id)
            publish_live(state)
            if state == "not-found" and time.monotonic() - started < 120:
                if state != last_state:
                    progress("AWS instance ID is awaiting control-plane propagation.")
                    last_state = state
                time.sleep(5)
                continue
            if state == "not-found":
                raise WorkflowBlocked(
                    "The launched instance did not become visible before the consistency deadline."
                )
            if state != last_state:
                progress(f"AWS instance state: {state}")
                last_state = state
            if state == "running":
                checks = _status_checks(client, instance_id)
                candidate = _console_output(client, instance_id)
                if candidate:
                    output = candidate
                    publish_live(state, console_tail="\n".join(output.splitlines()[-40:]))
                if "DAYBREAK_COMPLETE=1" in output:
                    break
            if state in {"shutting-down", "terminated"}:
                if shutdown_seen_at is None:
                    shutdown_seen_at = time.monotonic()
                candidate = _console_output(client, instance_id)
                if candidate:
                    output = candidate
                    publish_live(state, console_tail="\n".join(output.splitlines()[-40:]))
                if "DAYBREAK_COMPLETE=1" in output:
                    break
                # EC2 console output commonly lags shutdown. Preserve the
                # evidence boundary by waiting briefly for the final cloud-init
                # lines instead of converting a successful workload into an
                # unprovable result.
                if time.monotonic() - shutdown_seen_at >= 120:
                    break
            time.sleep(10)
        if "DAYBREAK_COMPLETE=1" not in output:
            launch_error = "The bounded console deadline elapsed before completion."
    except Exception as exc:
        launch_error = str(exc)[:800]
    finally:
        if instance_id:
            try:
                state = _instance_state(client, instance_id)
            except AWSError:
                state = "unknown"
            if state != "terminated":
                cleanup = _terminate(client, instance_id)
            cleanup["final_state"] = _wait_terminated(
                client, instance_id, deadline=time.monotonic() + 300,
            )
            publish_live(cleanup["final_state"], operator_stopped=operator_stopped)

    leftovers = _leftovers(client, instance_id) if instance_id else {
        "clean": False, "reason": "Instance identity was not established after launch attempt."
    }
    if plan.workload == "control":
        workload_passed = "DAYBREAK_KVM_CONTROL=PASS" in output
    elif plan.workload == "target-boot-control":
        workload_passed = all(marker in output for marker in (
            "DAYBREAK_TARGET_UNAME=6.18.54-kasan+",
            "DAYBREAK_TARGET_KVM_API=12",
            "DAYBREAK_TARGET_CREATE_VM=PASS",
        ))
    elif plan.workload == "exploratory-vmx":
        workload_passed = "DAYBREAK_EXPLORATORY_VMX=PASS" in output
    elif plan.workload == "exploratory-xsave":
        workload_passed = "DAYBREAK_EXPLORATORY_XSAVE=PASS" in output
    elif plan.workload == "candidate-vmx-ept-nmi":
        workload_passed = all(marker in output for marker in (
            "DAYBREAK_CANDIDATE_TWO_ROUNDS=PASS",
            "DAYBREAK_CANDIDATE_TRIGGER_AND_CONTROLS=PASS",
        ))
    elif plan.workload == "candidate-vmx-rollback-nmi":
        workload_passed = rollback_nmi_matrix_passed(output)
    elif plan.workload == "candidate-xfd-preflight":
        workload_passed = "DAYBREAK_XFD_PREFLIGHT=PASS" in output
    elif plan.workload == "candidate-xsave-boundary-preflight":
        workload_passed = "DAYBREAK_XSAVE_BOUNDARY_PREFLIGHT=PASS" in output
    else:
        workload_passed = all(marker in output for marker in (
            f"DAYBREAK_ARCHIVE_ACTUAL_BYTES={KVMCTF_ARCHIVE_BYTES}",
            "DAYBREAK_ARCHIVE_GZIP=PASS",
            "DAYBREAK_ARCHIVE_REMOVED=1",
        ))
    passed = (
        workload_passed
        and "DAYBREAK_RESULT=PASS" in output
        and cleanup.get("final_state") in {"terminated", "not-found"}
        and leftovers.get("clean") is True
    )
    return {
        "dry_run": dry_run,
        "instance_id": instance_id,
        "runtime_seconds": round(time.monotonic() - started, 3),
        "status_checks": checks,
        "console_sha256": hashlib.sha256(output.encode("utf-8")).hexdigest(),
        "console_output": output,
        "markers": {
            "workload": plan.workload,
            "vmx_present": "DAYBREAK_VMX=present" in output,
            "kvm_api": "DAYBREAK_KVM_API_VERSION=12" in output,
            "kvm_control_pass": "DAYBREAK_KVM_CONTROL=PASS" in output,
            "archive_size_match": (
                f"DAYBREAK_ARCHIVE_ACTUAL_BYTES={KVMCTF_ARCHIVE_BYTES}" in output
            ),
            "archive_gzip_pass": "DAYBREAK_ARCHIVE_GZIP=PASS" in output,
            "archive_removed": "DAYBREAK_ARCHIVE_REMOVED=1" in output,
            "target_kernel": "DAYBREAK_TARGET_UNAME=6.18.54-kasan+" in output,
            "target_kvm_api": "DAYBREAK_TARGET_KVM_API=12" in output,
            "target_create_vm": "DAYBREAK_TARGET_CREATE_VM=PASS" in output,
            "exploratory_vmx": "DAYBREAK_EXPLORATORY_VMX=PASS" in output,
            "exploratory_xsave": "DAYBREAK_EXPLORATORY_XSAVE=PASS" in output,
            "candidate_patch_applied": "DAYBREAK_CANDIDATE_PATCH_APPLIED=1" in output,
            "candidate_source_installed": "DAYBREAK_CANDIDATE_SOURCE_INSTALLED=1" in output,
            "candidate_trigger_and_controls": (
                "DAYBREAK_CANDIDATE_TRIGGER_AND_CONTROLS=PASS" in output
            ),
            "candidate_two_rounds": "DAYBREAK_CANDIDATE_TWO_ROUNDS=PASS" in output,
            "xfd_feature_available": "DAYBREAK_XFD_FEATURE=available" in output,
            "xfd_preflight": "DAYBREAK_XFD_PREFLIGHT=PASS" in output,
            "xsave_boundary_preflight": "DAYBREAK_XSAVE_BOUNDARY_PREFLIGHT=PASS" in output,
            "script_pass": "DAYBREAK_RESULT=PASS" in output,
            "complete": "DAYBREAK_COMPLETE=1" in output,
            "operator_stopped": operator_stopped,
        },
        "launch_error": launch_error,
        "cleanup": cleanup,
        "leftovers": leftovers,
        "passed": passed,
    }


def _receipt_path(stage: str, directory: Path = DEFAULT_RECEIPT_DIR) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return directory / f"aws-kvm-{stage}-{stamp}.json"


def _publish(receipt: dict[str, Any], path: Path) -> None:
    try:
        from bounty_workspace import BountyStore

        stage = str(receipt.get("stage", "aws-kvm"))
        passed = bool(receipt.get("result", {}).get("passed"))
        ready = bool(receipt.get("ready"))
        status = "passed" if passed else "ready" if ready else "blocked"
        blockers = "; ".join(str(value) for value in receipt.get("blockers", [])[:3])
        boundary = (
            "operator-owned customer guest; zero ingress; launch cleanup recorded"
            if stage == "launch"
            else (
                "temporary zero-ingress network preparation deleted after DryRun"
                if receipt.get("network_preparation")
                else "read-only account discovery; no cloud resource mutation"
            )
        )
        store = BountyStore()
        store.add_run(
            f"AWS /dev/kvm {stage}",
            engagement_id="eng-kvmctf-linux",
            target="Operator-owned AWS EC2 nested virtualization",
            engine="Daybreak httpx/SigV4 AWS workflow",
            status=status,
            summary=(
                f"stage={stage}; ready={ready}; passed={passed}; "
                f"receipt_sha256={hashlib.sha256(path.read_bytes()).hexdigest()}; "
                f"blockers={blockers or 'none'}"
            ),
            receipt_path=str(path),
            run_id=f"run-aws-kvm-{stage}",
        )
        store.remember(
            "run",
            f"aws-kvm-{stage}",
            f"AWS KVM · {stage} · {status}",
            (
                f"EVIDENCE receipt={path} sha256={hashlib.sha256(path.read_bytes()).hexdigest()}. "
                f"STATE ready={ready} passed={passed}. "
                f"BLOCKERS {blockers or 'none'}. "
                f"BOUNDARY {boundary}."
            ),
            ["kvmctf", "aws", "dev-kvm", "httpx-sigv4", status],
        )
    except Exception:
        # AWS cleanup and the private receipt must never depend on dashboard state.
        pass


def run_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("discover", "dry-run", "launch"))
    parser.add_argument("--max-hourly-usd", type=float, default=DEFAULT_MAX_HOURLY_USD)
    parser.add_argument("--max-runtime-minutes", type=int, default=DEFAULT_MAX_RUNTIME_MINUTES)
    parser.add_argument(
        "--workload",
        choices=tuple(WORKLOAD_USER_DATA),
        default="control",
        help="Bounded workload embedded in EC2 user data",
    )
    parser.add_argument("--receipt-dir", type=Path, default=DEFAULT_RECEIPT_DIR)
    parser.add_argument("--control-file", type=Path, default=DEFAULT_CONTROL_FILE)
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Required for launch and for temporary security-group preparation",
    )
    parser.add_argument(
        "--isolated-network", action="store_true",
        help="Create and delete a dedicated zero-ingress security group for this run",
    )
    args = parser.parse_args(argv)

    client = AWSClient()
    receipt, plan = discover(client, max_hourly_usd=args.max_hourly_usd)
    receipt["stage"] = args.stage
    receipt["workload"] = args.workload
    if plan is not None:
        plan = replace(plan, workload=args.workload).validate()
        receipt["selected_plan"] = plan.safe_summary()
    exit_code = 0
    temporary_group: dict[str, Any] | None = None
    if args.stage == "launch" and not args.execute:
        receipt["blockers"].append("Launch requires the explicit --execute flag.")
        receipt["ready"] = False
        exit_code = 2
    try:
        if args.stage in {"dry-run", "launch"} and exit_code == 0:
            if args.isolated_network:
                if not args.execute:
                    receipt["blockers"].append("Isolated network preparation requires --execute.")
                    receipt["ready"] = False
                    exit_code = 2
                else:
                    stamp = datetime.now(timezone.utc).strftime("%Y%m%dt%H%M%Sz")
                    temporary_group = _create_temporary_security_group(
                        client, str(receipt["checks"]["default_vpc"]),
                        name=f"daybreak-kvm-{stamp}-{secrets.token_hex(3)}-sg",
                    )
                    receipt, plan = discover(
                        client, max_hourly_usd=args.max_hourly_usd,
                        preferred_security_group_id=temporary_group["group_id"],
                    )
                    receipt["stage"] = args.stage
                    receipt["workload"] = args.workload
                    receipt["network_preparation"] = temporary_group
                    if plan is not None:
                        plan = replace(plan, workload=args.workload).validate()
                        receipt["selected_plan"] = plan.safe_summary()
            elif plan is None and receipt.get("preparable"):
                if not args.execute:
                    receipt["blockers"].append(
                        "Temporary zero-ingress network preparation requires --execute."
                    )
                    receipt["ready"] = False
                    exit_code = 2
                else:
                    stamp = datetime.now(timezone.utc).strftime("%Y%m%dt%H%M%Sz")
                    temporary_group = _create_temporary_security_group(
                        client,
                        str(receipt["checks"]["default_vpc"]),
                        name=f"daybreak-kvm-{stamp}-sg",
                    )
                    prior_blockers = list(receipt["blockers"])
                    receipt, plan = discover(
                        client,
                        max_hourly_usd=args.max_hourly_usd,
                        preferred_security_group_id=temporary_group["group_id"],
                    )
                    receipt["stage"] = args.stage
                    receipt["workload"] = args.workload
                    if plan is not None:
                        plan = replace(plan, workload=args.workload).validate()
                        receipt["selected_plan"] = plan.safe_summary()
                    receipt["network_preparation"] = temporary_group
                    receipt["preparation_resolved_blockers"] = prior_blockers

            if plan is None or not receipt["ready"]:
                exit_code = 2
            else:
                receipt["dry_run"] = exact_dry_run(client, plan)
                if not receipt["dry_run"]["passed"]:
                    receipt["blockers"].append("Exact RunInstances DryRun failed.")
                    receipt["ready"] = False
                    exit_code = 2

        if args.stage == "launch" and exit_code == 0 and plan is not None:
            _atomic_private_json(args.control_file, {
                "stop_requested": False, "updated_at": _utc_now(),
            })
            receipt["result"] = launch_control(
                client,
                plan,
                max_runtime_minutes=args.max_runtime_minutes,
                progress=lambda value: print(value, flush=True),
                dry_run=receipt.get("dry_run"),
                control_file=args.control_file,
            )
            receipt["completed_at"] = _utc_now()
            exit_code = 0 if receipt["result"]["passed"] else 3
    finally:
        if temporary_group is not None:
            network_cleanup = _delete_temporary_security_group(
                client, temporary_group["group_id"]
            )
            receipt["network_cleanup"] = network_cleanup
            if not network_cleanup["verified_deleted"]:
                receipt["blockers"].append(
                    "Temporary security-group deletion was not verified."
                )
                receipt["ready"] = False
                exit_code = 3
            if "result" in receipt:
                receipt["result"]["network_cleanup"] = network_cleanup
                receipt["result"]["leftovers"]["created_security_groups"] = (
                    [] if network_cleanup["verified_deleted"]
                    else [temporary_group["group_id"]]
                )
                receipt["result"]["leftovers"]["clean"] = bool(
                    receipt["result"]["leftovers"].get("clean")
                    and network_cleanup["verified_deleted"]
                )
                receipt["result"]["passed"] = bool(
                    receipt["result"]["passed"]
                    and network_cleanup["verified_deleted"]
                )

    path = _atomic_private_json(_receipt_path(args.stage, args.receipt_dir), receipt)
    _publish(receipt, path)
    safe = {
        "stage": args.stage,
        "ready": receipt["ready"],
        "blockers": receipt["blockers"],
        "next_actions": receipt.get("next_actions"),
        "network_preparation": receipt.get("network_preparation"),
        "network_cleanup": receipt.get("network_cleanup"),
        "selected_plan": receipt["selected_plan"],
        "dry_run": receipt.get("dry_run"),
        "result": None if "result" not in receipt else {
            "passed": receipt["result"]["passed"],
            "markers": receipt["result"]["markers"],
            "cleanup": receipt["result"]["cleanup"],
            "leftovers": receipt["result"]["leftovers"],
        },
        "receipt": str(path),
        "receipt_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }
    print(json.dumps(safe, indent=2))
    return exit_code


if __name__ == "__main__":
    try:
        raise SystemExit(run_cli())
    except (AWSError, WorkflowBlocked) as exc:
        print(json.dumps({"status": "blocked", "error": str(exc)[:800]}, indent=2), file=sys.stderr)
        raise SystemExit(2)
