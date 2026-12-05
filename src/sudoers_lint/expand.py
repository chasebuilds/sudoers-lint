"""Alias expansion: turn parsed user specs into a flat, ordered table of effective rules."""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from .loader import Policy
from .model import ALIAS_NAME, AliasDef, Command, DefaultsEntry, Loc, Member, Problem, UserSpec

DEFAULT_TAGS = {"PASSWD", "EXEC", "NOSETENV", "NOLOG_INPUT", "NOLOG_OUTPUT", "NOFOLLOW", "NOINTERCEPT"}


@dataclass(frozen=True)
class Atom:
    name: str
    negated: bool
    via: tuple[str, ...] = ()

    def display(self) -> str:
        return ("!" if self.negated else "") + self.name


@dataclass
class Rule:
    index: int
    users: tuple[Atom, ...]
    hosts: tuple[Atom, ...]
    runas_users: tuple[Atom, ...] | None  # None: not given, sudo uses runas_default (root)
    runas_groups: tuple[Atom, ...] | None
    tags: dict[str, str]
    options: dict[str, str]
    command: Command
    via: tuple[str, ...]
    loc: Loc
    spec_loc: Loc
    group: int  # index of the host-level privilege this rule came from

    @property
    def effective_tags(self) -> frozenset[str]:
        return frozenset(t for t in self.tags.values() if t not in DEFAULT_TAGS)

    def runas_display(self) -> str:
        if self.runas_users is None and self.runas_groups is None:
            return "root"
        users = ", ".join(a.display() for a in self.runas_users or ()) or "(self)"
        if self.runas_groups:
            return f"{users} : {', '.join(a.display() for a in self.runas_groups)}"
        return users

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "users": [a.display() for a in self.users],
            "hosts": [a.display() for a in self.hosts],
            "runas": self.runas_display(),
            "command": self.command.display(),
            "kind": self.command.kind,
            "negated": self.command.negated,
            "tags": sorted(self.tags.values()),
            "options": self.options,
            "via": list(self.via),
            "loc": str(self.loc),
            "file": self.loc.file,
            "line": self.loc.line,
        }


@dataclass
class Expanded:
    rules: list[Rule] = field(default_factory=list)
    defaults: list[DefaultsEntry] = field(default_factory=list)
    aliases: dict[str, dict[str, AliasDef]] = field(default_factory=dict)
    undefined: list[tuple[str, str, Loc]] = field(default_factory=list)
    problems: list[Problem] = field(default_factory=list)


class Expander:
    def __init__(self, policy: Policy):
        self.policy = policy
        self.out = Expanded(aliases={"user": {}, "runas": {}, "host": {}, "cmnd": {}})
        for entry in policy.entries:
            if isinstance(entry, AliasDef):
                table = self.out.aliases[entry.kind]
                if entry.name in table:
                    self.out.problems.append(Problem(
                        "alias", f"{entry.kind} alias {entry.name} redefined (first at {table[entry.name].loc})",
                        entry.loc, "low"))
                table[entry.name] = entry
        self._undef_seen: set[tuple[str, str, Loc]] = set()

    def _undefined(self, name: str, kind: str, loc: Loc) -> None:
        key = (name, kind, loc)
        if key not in self._undef_seen:
            self._undef_seen.add(key)
            self.out.undefined.append(key)

    def members(self, kinds: tuple[str, ...], items: list[Member], neg: bool = False,
                via: tuple[str, ...] = (), seen: tuple[str, ...] = ()) -> list[Atom]:
        out: list[Atom] = []
        for m in items:
            negated = m.negated ^ neg
            if m.name != "ALL" and ALIAS_NAME.match(m.name):
                alias = next((self.out.aliases[k][m.name] for k in kinds if m.name in self.out.aliases[k]), None)
                if alias is None:
                    self._undefined(m.name, kinds[0], m.loc)
                    continue
                if m.name in seen:
                    self.out.problems.append(Problem("alias", f"alias {m.name} refers to itself", m.loc, "medium"))
                    continue
                out.extend(self.members(kinds, alias.members, negated, (*via, m.name), (*seen, m.name)))
            else:
                out.append(Atom(m.name, negated, via))
        return out

    def commands(self, cmd: Command, neg: bool = False, via: tuple[str, ...] = (),
                 seen: tuple[str, ...] = ()) -> list[tuple[Command, tuple[str, ...]]]:
        negated = cmd.negated ^ neg
        if cmd.kind != "alias":
            return [(replace(cmd, negated=negated), via)]
        alias = self.out.aliases["cmnd"].get(cmd.name)
        if alias is None:
            self._undefined(cmd.name, "cmnd", cmd.loc)
            return []
        if cmd.name in seen:
            self.out.problems.append(Problem("alias", f"alias {cmd.name} refers to itself", cmd.loc, "medium"))
            return []
        out = []
        for inner in alias.commands:
            out.extend(self.commands(inner, negated, (*via, cmd.name), (*seen, cmd.name)))
        return out

    def run(self) -> Expanded:
        group = 0
        for entry in self.policy.entries:
            if isinstance(entry, DefaultsEntry):
                self.out.defaults.append(entry)
                if entry.scope_type in (":", "@", ">"):
                    kinds = {":": ("user",), "@": ("host",), ">": ("runas", "user")}[entry.scope_type]
                    self.members(kinds, entry.scope)
                continue
            if not isinstance(entry, UserSpec):
                continue
            users = tuple(self.members(("user",), entry.users))
            for priv in entry.privileges:
                group += 1
                hosts = tuple(self.members(("host",), priv.hosts))
                for spec in priv.cmnds:
                    ru = None if spec.runas_users is None else tuple(self.members(("runas", "user"), spec.runas_users))
                    rg = None if spec.runas_groups is None else tuple(self.members(("runas",), spec.runas_groups))
                    for cmd, via in self.commands(spec.command):
                        self.out.rules.append(Rule(
                            len(self.out.rules), users, hosts, ru, rg, spec.tags, spec.options,
                            replace(cmd, loc=spec.command.loc) if via else cmd, via, spec.command.loc, entry.loc, group))
        return self.out


def expand(policy: Policy) -> Expanded:
    return Expander(policy).run()
