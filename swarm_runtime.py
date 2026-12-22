"""Shared GUI/CLI settings for bounded hierarchical worker runs."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import math
import os


@dataclass(frozen=True)
class SwarmRuntime:
    workers: int = 128
    parallelism: int = 128
    adaptive: bool = True
    memory: bool = True

    def validate(self):
        if type(self.workers) is not int or not 1 <= self.workers <= 128:
            raise ValueError("Worker capacity must be 1 through 128.")
        if type(self.parallelism) is not int or not 1 <= self.parallelism <= self.workers:
            raise ValueError("Concurrent processes must be 1 through worker capacity.")
        if type(self.adaptive) is not bool or type(self.memory) is not bool:
            raise ValueError("Adaptive scheduling and shared memory must be boolean.")
        return self

    @classmethod
    def load(cls):
        from secure_store import get_app_setting
        return cls(int(get_app_setting('swarm.workers', '128')),
                   int(get_app_setting('swarm.parallelism', '128')),
                   get_app_setting('swarm.adaptive', '1') == '1',
                   get_app_setting('swarm.memory', '1') == '1').validate()

    def save(self):
        from secure_store import set_app_setting
        self.validate()
        for key, value in (('workers', self.workers), ('parallelism', self.parallelism),
                           ('adaptive', int(self.adaptive)), ('memory', int(self.memory))):
            set_app_setting('swarm.' + key, str(value))

    def admitted_parallelism(self):
        """Reserve headroom using both host and cgroup memory availability."""
        self.validate()
        if not self.adaptive:
            return self.parallelism
        available = 2 * 1024**3
        try:
            available = int(next(line.split()[1] for line in
                                Path('/proc/meminfo').read_text().splitlines()
                                if line.startswith('MemAvailable:'))) * 1024
            limit = Path('/sys/fs/cgroup/memory.max').read_text().strip()
            if limit != 'max':
                used = int(Path('/sys/fs/cgroup/memory.current').read_text())
                available = min(available, max(0, int(limit) - used))
        except (OSError, ValueError, StopIteration):
            pass
        memory_slots = max(1, (available - 1024**3) // (512 * 1024**2))
        cpus = os.cpu_count() or 1
        try:
            quota, period = Path('/sys/fs/cgroup/cpu.max').read_text().split()
            if quota != 'max':
                cpus = min(cpus, max(1, math.ceil(int(quota) / int(period))))
        except (OSError, ValueError, ZeroDivisionError):
            pass
        return min(self.parallelism, max(1, cpus * 2), memory_slots)
