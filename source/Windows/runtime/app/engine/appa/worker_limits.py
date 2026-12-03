"""OS resource ceilings for expendable public-reader processes.

Call only inside the dedicated child or the legacy reader command. Parser and
pipe budgets remain mandatory on platforms without POSIX resource limits.
"""
from __future__ import annotations

import os

PUBLIC_MEMORY_BYTES = 512 * 1024 * 1024
PUBLIC_CPU_SECONDS = 20


def apply_worker_limits(*, memory_bytes=PUBLIC_MEMORY_BYTES, cpu_seconds=PUBLIC_CPU_SECONDS):
    if memory_bytes < 16 * 1024 * 1024 or cpu_seconds < 1:
        raise ValueError("Invalid public worker resource limits")
    if os.name != "posix":
        return False
    import resource

    def tighten(kind, desired_soft, desired_hard):
        old_soft, old_hard = resource.getrlimit(kind)
        hard = desired_hard if old_hard == resource.RLIM_INFINITY else min(old_hard, desired_hard)
        soft = min(desired_soft, hard)
        if old_soft != resource.RLIM_INFINITY:
            soft = min(soft, old_soft)
        # Never relax externally imposed limits. Failure on a supported POSIX
        # host prevents this public operation from running without its ceiling.
        resource.setrlimit(kind, (soft, hard))

    tighten(resource.RLIMIT_AS, memory_bytes, memory_bytes)
    tighten(resource.RLIMIT_CPU, cpu_seconds, cpu_seconds + 1)
    return True
