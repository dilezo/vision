"""Registry of all supervision check modules."""

from __future__ import annotations

from typing import Callable

from vision_core.checks.ai import run_check as check_ai
from vision_core.checks.appsec import run_check as check_appsec
from vision_core.checks.backups import run_check as check_backups
from vision_core.checks.containers import run_check as check_containers
from vision_core.checks.crypto import run_check as check_crypto
from vision_core.checks.cve import run_check as check_cve
from vision_core.checks.databases import run_check as check_databases
from vision_core.checks.hardening import run_check as check_hardening
from vision_core.checks.network import run_check as check_network
from vision_core.checks.persistence import run_check as check_persistence
from vision_core.checks.runtime import run_check as check_runtime
from vision_core.checks.storage import run_check as check_storage
from vision_core.checks.system import run_check as check_system
from vision_core.checks.updates import run_check as check_updates
from vision_core.models import CheckResult

CheckFn = Callable[[dict], CheckResult]

CHECK_REGISTRY: list[tuple[str, CheckFn]] = [
    ("system", check_system),
    ("storage", check_storage),
    ("updates", check_updates),
    ("network", check_network),
    ("crypto", check_crypto),
    ("databases", check_databases),
    ("cve", check_cve),
    ("containers", check_containers),
    ("appsec", check_appsec),
    ("ai", check_ai),
    ("hardening", check_hardening),
    ("persistence", check_persistence),
    ("backups", check_backups),
    ("runtime", check_runtime),
]
