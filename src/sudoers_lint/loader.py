"""Read sudoers files and resolve #include / @include / #includedir / @includedir.

Paths written inside sudoers files are POSIX paths, so they are handled with PurePosixPath and
only mapped to a real file at the last moment. With --root, absolute paths inside the files are
resolved under that directory (like a chroot), which is how the tests and examples run on Windows.
"""

from __future__ import annotations

import os
import posixpath
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .model import Entry, Include, Loc, Problem
from .parser import parse_text

MAX_DEPTH = 128


@dataclass
class FileRecord:
    logical: str
    real: str
    parent: str | None
    via: str  # "cli", "include", "includedir"
    entries: int = 0


@dataclass
class Policy:
    entries: list[Entry] = field(default_factory=list)
    problems: list[Problem] = field(default_factory=list)
    files: list[FileRecord] = field(default_factory=list)
    fragment: bool = False


def includedir_skips(name: str) -> bool:
    """sudo skips files in an includedir whose names end in '~' or contain a '.'."""
    return name.endswith("~") or "." in name


class Loader:
    def __init__(self, root: Path | None = None, hostname: str | None = None):
        self.root = root.resolve() if root else None
        self.hostname = hostname
        self.policy = Policy()

    def logical_for(self, path: Path) -> PurePosixPath:
        if self.root:
            try:
                rel = path.resolve().relative_to(self.root)
                return PurePosixPath("/", *rel.parts)
            except ValueError:
                pass
        return PurePosixPath(path.as_posix())

    def real_for_absolute(self, logical: PurePosixPath) -> Path:
        norm = PurePosixPath(posixpath.normpath(str(logical)))
        if self.root:
            return self.root.joinpath(*norm.parts[1:])
        return Path(str(norm))

    def load(self, paths: list[Path]) -> Policy:
        for path in paths:
            logical = self.logical_for(path)
            if path.is_dir():
                self._load_dir(path, logical, [], None, "cli")
            else:
                self._load_file(path, logical, [], None, "cli")
        return self.policy

    @staticmethod
    def _key(path: Path) -> str:
        try:
            return os.path.normcase(str(path.resolve()))
        except OSError:
            return os.path.normcase(str(path.absolute()))

    def _load_file(self, real: Path, logical: PurePosixPath, stack: list[str], inc: Include | None, via: str) -> None:
        key = self._key(real)
        where = inc.loc if inc else Loc(str(logical))
        if key in stack:
            self.policy.problems.append(Problem("include-cycle", f"include cycle: {logical} is already being read", where, "high"))
            return
        if len(stack) >= MAX_DEPTH:
            self.policy.problems.append(Problem("include-cycle", f"include depth over {MAX_DEPTH} at {logical}", where, "high"))
            return
        try:
            data = real.read_bytes()
        except FileNotFoundError:
            self.policy.problems.append(Problem("include-missing", f"cannot open {logical}: file not found", where, "medium"))
            return
        except OSError as e:
            self.policy.problems.append(Problem("read", f"cannot read {logical}: {e.strerror or e}", where, "medium"))
            return
        text = data.decode("utf-8", errors="replace")
        record = FileRecord(str(logical), str(real), str(inc.loc.file) if inc else None, via)
        self.policy.files.append(record)
        parsed = parse_text(text, str(logical))
        self.policy.problems.extend(parsed.problems)
        stack = [*stack, key]
        for entry in parsed.entries:
            if isinstance(entry, Include):
                self._include(entry, real, logical, stack)
            else:
                record.entries += 1
                self.policy.entries.append(entry)

    def _include(self, inc: Include, cur_real: Path, cur_logical: PurePosixPath, stack: list[str]) -> None:
        target = inc.path
        if "%h" in target:
            if not self.hostname:
                self.policy.problems.append(
                    Problem("include-missing", f"'{target}' uses %h; pass --hostname to resolve it", inc.loc, "info"))
                return
            target = target.replace("%h", self.hostname)
        t = PurePosixPath(target)
        if t.is_absolute():
            logical = PurePosixPath(posixpath.normpath(target))
            real = self.real_for_absolute(logical)
        else:
            logical = PurePosixPath(posixpath.normpath(str(cur_logical.parent / t)))
            real = cur_real.parent.joinpath(*t.parts)
        if inc.is_dir:
            self._load_dir(real, logical, stack, inc, "includedir")
        else:
            self._load_file(real, logical, stack, inc, "include")

    def _load_dir(self, real: Path, logical: PurePosixPath, stack: list[str], inc: Include | None, via: str) -> None:
        where = inc.loc if inc else Loc(str(logical))
        try:
            names = sorted(p.name for p in real.iterdir())
        except FileNotFoundError:
            self.policy.problems.append(Problem("include-missing", f"include directory {logical} does not exist", where, "info"))
            return
        except NotADirectoryError:
            self.policy.problems.append(Problem("include-missing", f"{logical} is not a directory", where, "medium"))
            return
        except OSError as e:
            self.policy.problems.append(Problem("read", f"cannot list {logical}: {e.strerror or e}", where, "medium"))
            return
        for name in names:
            child = real / name
            if not child.is_file():
                continue
            if includedir_skips(name):
                self.policy.problems.append(Problem(
                    "include-skipped", f"{logical / name} is skipped by sudo (name contains '.' or ends with '~')",
                    where, "info"))
                continue
            self._load_file(child, logical / name, stack, inc, via)


def load(paths: list[Path], root: Path | None = None, hostname: str | None = None, fragment: bool = False) -> Policy:
    policy = Loader(root, hostname).load(paths)
    policy.fragment = fragment
    return policy
