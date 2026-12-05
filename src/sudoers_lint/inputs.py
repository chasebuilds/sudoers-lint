"""Optional inputs: a manifest of file owners/modes and a group membership file."""

from __future__ import annotations

import json
import tomllib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

TRUSTED_OWNERS = {"root", "0"}
TRUSTED_GROUPS = {"root", "0"}


@dataclass(frozen=True)
class PathInfo:
    path: PurePosixPath
    owner: str
    group: str
    mode: int

    def writable_reason(self) -> str | None:
        reasons = []
        if self.owner not in TRUSTED_OWNERS:
            reasons.append(f"owned by {self.owner}")
        if self.mode & 0o002:
            reasons.append("world-writable")
        if self.mode & 0o020 and self.group not in TRUSTED_GROUPS:
            reasons.append(f"writable by group {self.group}")
        return ", ".join(reasons) or None


class ManifestError(ValueError):
    pass


def _mode(value) -> int:
    if isinstance(value, int):
        return value
    text = str(value).strip().lower().removeprefix("0o")
    try:
        return int(text, 8)
    except ValueError as e:
        raise ManifestError(f"bad mode {value!r}: use an octal string like \"0755\"") from e


def load_manifest(path: Path) -> dict[PurePosixPath, PathInfo]:
    raw = path.read_bytes()
    try:
        data = tomllib.loads(raw.decode("utf-8")) if path.suffix.lower() == ".toml" else json.loads(raw)
    except (tomllib.TOMLDecodeError, json.JSONDecodeError, UnicodeDecodeError) as e:
        raise ManifestError(f"{path}: {e}") from e
    items = data.get("paths", data.get("path", [])) if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ManifestError(f"{path}: expected a list under 'paths'")
    out = {}
    for item in items:
        try:
            p = PurePosixPath(item["path"])
        except (KeyError, TypeError) as e:
            raise ManifestError(f"{path}: every entry needs a 'path'") from e
        if not p.is_absolute():
            raise ManifestError(f"{path}: manifest path {p} must be absolute")
        out[p] = PathInfo(p, str(item.get("owner", "root")), str(item.get("group", "root")), _mode(item.get("mode", "0755")))
    return out


def writable_findings(manifest: dict[PurePosixPath, PathInfo], target: PurePosixPath) -> list[tuple[PathInfo, str]]:
    """The target and each parent directory that the manifest marks as writable by non-root."""
    hits = []
    for p in (target, *target.parents):
        info = manifest.get(p)
        if info:
            reason = info.writable_reason()
            if reason:
                hits.append((info, reason))
    return hits


def load_groups(path: Path) -> dict[str, set[str]]:
    """Group membership as {group: {users}}. Accepts /etc/group format or JSON {group: [users]}."""
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        return {str(g): {str(u) for u in users} for g, users in data.items()}
    groups: dict[str, set[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) >= 4:
            groups[parts[0]] = {u.strip() for u in parts[3].split(",") if u.strip()}
        elif len(parts) == 2:
            groups[parts[0].strip()] = {u.strip() for u in parts[1].replace(",", " ").split() if u.strip()}
    return groups
