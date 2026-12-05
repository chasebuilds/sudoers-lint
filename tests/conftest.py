from __future__ import annotations

from pathlib import Path

import pytest

from sudoers_lint.api import analyze


def write(base: Path, rel: str, text: str) -> Path:
    path = base.joinpath(*rel.split("/"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


@pytest.fixture
def lint(tmp_path):
    """Lint one sudoers text placed at <tmp>/etc/sudoers, with <tmp> as the root."""

    def run(text: str, manifest: str | None = None, fragment: bool = True, files: dict[str, str] | None = None):
        main = write(tmp_path, "etc/sudoers", text)
        for rel, body in (files or {}).items():
            write(tmp_path, rel, body)
        mpath = write(tmp_path, "manifest.toml", manifest) if manifest else None
        return analyze([main], root=tmp_path, manifest=mpath, fragment=fragment)

    return run


def ids(result, line: int | None = None) -> list[str]:
    return sorted(f.rule_id for f in result.findings if line is None or f.loc.line == line)
