"""Data model shared by the parser, loader, expander and checks."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

GLOB_CHARS = "*?["
ALIAS_NAME = re.compile(r"[A-Z][A-Z0-9_]*\Z")


@dataclass(frozen=True)
class Loc:
    """A position in a sudoers file. line 0 means the finding is about the file as a whole."""

    file: str
    line: int = 0
    col: int = 1

    def __str__(self) -> str:
        return f"{self.file}:{self.line}:{self.col}" if self.line else self.file


@dataclass
class Member:
    name: str
    negated: bool
    loc: Loc


def has_unescaped_glob(text: str) -> bool:
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch in GLOB_CHARS:
            return True
        i += 1
    return False


def unescape(text: str) -> str:
    out = []
    i = 0
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text):
            out.append(text[i + 1])
            i += 2
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


@dataclass
class Command:
    """One command reference.

    kind: all | alias | path | dir | sudoedit | regex
    args: None means any arguments are allowed, '""' means no arguments, otherwise the raw
    argument text (escapes kept so wildcards can be told apart from literal characters).
    """

    kind: str
    name: str
    args: str | None
    negated: bool
    loc: Loc
    digests: tuple[str, ...] = ()

    @property
    def args_mode(self) -> str:
        if self.args is None:
            return "any"
        if self.args == '""':
            return "none"
        if self.kind == "regex" or has_unescaped_glob(self.args):
            return "wildcard"
        return "fixed"

    def display(self) -> str:
        text = self.name if self.args is None else f"{self.name} {self.args}"
        if self.digests:
            text = f"{','.join(d.split(':')[0] + ':...' for d in self.digests)} {text}"
        return ("!" if self.negated else "") + text


@dataclass
class CmndSpec:
    runas_users: list[Member] | None  # None: no runas spec given (defaults to root)
    runas_groups: list[Member] | None
    tags: dict[str, str]  # tag group -> tag, e.g. {"auth": "NOPASSWD"}
    options: dict[str, str]
    command: Command


@dataclass
class Privilege:
    hosts: list[Member]
    cmnds: list[CmndSpec]


@dataclass
class UserSpec:
    users: list[Member]
    privileges: list[Privilege]
    loc: Loc


@dataclass
class AliasDef:
    kind: str  # user | runas | host | cmnd
    name: str
    members: list[Member] = field(default_factory=list)
    commands: list[Command] = field(default_factory=list)
    loc: Loc = field(default_factory=lambda: Loc("?"))


@dataclass
class DefaultParam:
    name: str
    op: str | None  # None, "=", "+=", "-="
    value: str | None
    negated: bool
    loc: Loc


@dataclass
class DefaultsEntry:
    scope_type: str  # "" global, "@" host, ":" user, ">" runas, "!" command
    scope: list[Member]
    params: list[DefaultParam]
    loc: Loc


@dataclass
class Include:
    directive: str  # "#include", "@include", "#includedir", "@includedir"
    path: str
    loc: Loc

    @property
    def is_dir(self) -> bool:
        return self.directive.endswith("dir")


@dataclass
class Problem:
    """Something wrong with reading or parsing the input (not a policy finding)."""

    kind: str  # parse | include-missing | include-cycle | include-skipped | read | alias
    message: str
    loc: Loc
    severity: str = "high"


Entry = AliasDef | DefaultsEntry | UserSpec | Include
