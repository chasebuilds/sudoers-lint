"""One call that runs the whole pipeline: load, expand, check."""

from __future__ import annotations

from pathlib import Path

from .checks import run_checks
from .expand import expand
from .inputs import load_manifest
from .loader import load
from .report import Result


def analyze(paths: list[Path], root: Path | None = None, manifest: Path | None = None,
            hostname: str | None = None, fragment: bool = False) -> Result:
    policy = load(paths, root=root, hostname=hostname, fragment=fragment)
    ex = expand(policy)
    findings = run_checks(policy, ex, load_manifest(manifest) if manifest else None)
    return Result(policy, ex, findings)
