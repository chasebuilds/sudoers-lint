"""Findings: each check reads the expanded rule table and the Defaults entries."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from . import escapes
from .catalog import BY_ID, SEVERITY_RANK
from .expand import Atom, Expanded, Rule
from .inputs import PathInfo, writable_findings
from .loader import Policy
from .model import Loc, Problem, unescape

DANGEROUS_ENV = {
    "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "LD_DEBUG_OUTPUT", "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP",
    "PYTHONINSPECT", "PERL5LIB", "PERLLIB", "PERL5OPT", "RUBYLIB", "RUBYOPT", "NODE_OPTIONS", "NODE_PATH",
    "BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS", "PS4", "IFS", "GCONV_PATH", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
    "GIT_EXEC_PATH", "GIT_SSH_COMMAND", "EDITOR", "VISUAL", "PAGER", "SUDO_EDITOR", "PATH", "TCLLIBPATH", "LUA_PATH",
    "LUA_CPATH", "PHPRC",
}
PROBLEM_RULE = {"parse": "SL016", "include-missing": "SL017", "include-cycle": "SL017", "include-skipped": "SL017",
                "read": "SL017", "alias": "SL018"}


@dataclass
class Finding:
    rule_id: str
    severity: str
    message: str
    loc: Loc
    related: list[tuple[Loc, str]] = field(default_factory=list)

    @property
    def name(self) -> str:
        return BY_ID[self.rule_id].name

    def to_dict(self) -> dict:
        return {
            "rule": self.rule_id,
            "name": self.name,
            "severity": self.severity,
            "message": self.message,
            "file": self.loc.file,
            "line": self.loc.line,
            "col": self.loc.col,
            "related": [{"loc": str(loc), "message": msg} for loc, msg in self.related],
        }


def _names(atoms) -> set[str]:
    return {a.name for a in atoms if not a.negated}


def _has_neg(atoms) -> bool:
    return any(a.negated for a in atoms)


def _users_overlap(a: Rule, b: Rule) -> bool:
    x, y = _names(a.users), _names(b.users)
    return "ALL" in x or "ALL" in y or bool(x & y)


def _covers(big, small) -> bool:
    """True when the positive atoms of `big` include everything in `small` (no negations involved)."""
    if _has_neg(big) or _has_neg(small):
        return False
    b = _names(big)
    return "ALL" in b or _names(small) <= b


ROOT = (Atom("root", False),)


def _runas(rule: Rule) -> tuple[Atom, ...]:
    return rule.runas_users if rule.runas_users is not None else ROOT


def _atom_key(atoms) -> frozenset | None:
    return None if atoms is None else frozenset((a.name, a.negated) for a in atoms)


def _runas_covers(big: Rule, small: Rule) -> bool:
    if big.runas_groups is not None and small.runas_groups is not None:
        if not _covers(big.runas_groups, small.runas_groups):
            return False
    elif small.runas_groups is not None and big.runas_groups is None:
        return False
    return _covers(_runas(big), _runas(small))


def _cmd_key(rule: Rule) -> tuple:
    c = rule.command
    return (c.kind, c.name, c.args, c.digests)


def _who(rule: Rule) -> str:
    return ", ".join(a.display() for a in rule.users) or "(nobody)"


def _via(rule: Rule) -> str:
    return f" (via {' > '.join(rule.via)})" if rule.via else ""


class Checker:
    def __init__(self, policy: Policy, ex: Expanded, manifest: dict[PurePosixPath, PathInfo] | None = None):
        self.policy = policy
        self.ex = ex
        self.manifest = manifest or {}
        self.findings: list[Finding] = []

    def add(self, rule_id: str, message: str, loc: Loc, severity: str | None = None, related=None) -> None:
        self.findings.append(Finding(rule_id, severity or BY_ID[rule_id].severity, message, loc, related or []))

    def run(self) -> list[Finding]:
        for prob in [*self.policy.problems, *self.ex.problems]:
            self._problem(prob)
        for name, kind, loc in self.ex.undefined:
            self.add("SL018", f"{kind} alias {name} is used but never defined", loc)
        for rule in self.ex.rules:
            self._rule(rule)
        self._negation_blacklists()
        self._duplicates_and_shadows()
        self._defaults()
        order = {f.logical: i for i, f in enumerate(self.policy.files)}
        self.findings.sort(key=lambda f: (order.get(f.loc.file, len(order)), f.loc.file, f.loc.line, f.loc.col,
                                          SEVERITY_RANK[f.severity], f.rule_id))
        return self.findings

    def _problem(self, prob: Problem) -> None:
        rule_id = PROBLEM_RULE.get(prob.kind, "SL016")
        if prob.kind == "alias" and "redefined" in prob.message:
            rule_id = "SL014"
        self.add(rule_id, prob.message, prob.loc, prob.severity)

    # ----- per rule -----
    def _rule(self, rule: Rule) -> None:
        cmd = rule.command
        if cmd.negated:
            return
        who = _who(rule)
        tags = rule.tags
        if cmd.kind == "all":
            if tags.get("auth") == "NOPASSWD":
                self.add("SL001", f"{who} may run ALL commands as ({rule.runas_display()}) without a password{_via(rule)}", rule.loc)
            else:
                self.add("SL002", f"{who} may run ALL commands as ({rule.runas_display()}){_via(rule)}", rule.loc)
            return
        if tags.get("setenv") == "SETENV":
            self.add("SL008", f"SETENV on {cmd.display()} lets {who} set any environment variable{_via(rule)}", rule.loc)
        if rule.runas_users and any(a.name == "ALL" and not a.negated for a in rule.runas_users):
            self.add("SL013", f"{cmd.display()} may be run as any user (runas ALL){_via(rule)}", rule.loc)
        if cmd.kind in ("dir", "regex"):
            what = "every program in directory" if cmd.kind == "dir" else "every command matching the expression"
            self.add("SL004", f"{who} may run {what} {cmd.name}{_via(rule)}", rule.loc)
        elif cmd.kind == "path":
            if not cmd.name.startswith("/"):
                self.add("SL005", f"command '{cmd.name}' is not an absolute path{_via(rule)}", rule.loc)
            if any(ch in cmd.name for ch in "*?["):
                self.add("SL004", f"command path {cmd.name} contains a wildcard{_via(rule)}", rule.loc)
            elif cmd.args_mode == "wildcard":
                self.add("SL004", f"arguments '{cmd.args}' of {cmd.name} contain a wildcard; '*' also matches spaces "
                                  f"and '/'{_via(rule)}", rule.loc)
            self._escape(rule)
            self._writable(rule)
        elif cmd.kind == "sudoedit" and cmd.args_mode == "wildcard":
            self.add("SL004", f"sudoedit arguments '{cmd.args}' contain a wildcard{_via(rule)}", rule.loc, "low")

    def _escape(self, rule: Rule) -> None:
        cmd = rule.command
        entry = escapes.lookup(cmd.name)
        if not entry or not escapes.is_risky(entry, cmd.args_mode, cmd.args):
            return
        severity = "critical" if entry.category == "shell" and cmd.args_mode in ("any", "wildcard") else "high"
        note = ""
        if rule.tags.get("exec") == "NOEXEC" and entry.category in ("editor", "pager", "client", "service-tool", "finder"):
            severity = "medium"
            note = " NOEXEC is set, which blocks the usual escape for dynamically linked programs."
        args = {"any": "with any arguments", "wildcard": "with wildcard arguments",
                "fixed": "even with fixed arguments", "none": "even with no arguments"}[cmd.args_mode]
        self.add("SL003", f"{cmd.name} ({entry.category}) allowed {args}: {entry.mechanism}{note}{_via(rule)}",
                 rule.loc, severity)

    def _writable(self, rule: Rule) -> None:
        cmd = rule.command
        if not self.manifest or not cmd.name.startswith("/"):
            return
        targets = [(PurePosixPath(cmd.name), "command")]
        entry = escapes.lookup(cmd.name)
        if entry and entry.category in ("interpreter", "shell") and cmd.args_mode == "fixed":
            script = next((a for a in (cmd.args or "").split() if a.startswith("/")), None)
            if script:
                targets.append((PurePosixPath(unescape(script)), "script"))
        for path, label in targets:
            for info, reason in writable_findings(self.manifest, path):
                target = f"{label} {path}" if info.path == path else f"parent directory {info.path} of the {label} {path}"
                self.add("SL006", f"{target} is {reason} "
                                  f"(owner {info.owner}, group {info.group}, mode {info.mode:04o}){_via(rule)}", rule.loc)

    # ----- cross-rule -----
    def _negation_blacklists(self) -> None:
        alls = [r for r in self.ex.rules if r.command.kind == "all" and not r.command.negated]
        for rule in self.ex.rules:
            if not rule.command.negated or rule.command.kind == "all":
                continue
            base = next((a for a in alls if _users_overlap(a, rule)), None)
            if base:
                self.add("SL012", f"'{rule.command.display()}' tries to subtract from ALL granted at {base.loc}; "
                                  f"this is easy to bypass{_via(rule)}", rule.loc, related=[(base.loc, "ALL granted here")])

    def _duplicates_and_shadows(self) -> None:
        rules = self.ex.rules
        dup_reported: set[int] = set()
        for i, early in enumerate(rules):
            shadow_by = None
            for late in rules[i + 1:]:
                same = (_cmd_key(early) == _cmd_key(late) and _names(early.users) == _names(late.users)
                        and not _has_neg(early.users) and not _has_neg(late.users)
                        and _names(early.hosts) == _names(late.hosts) and _atom_key(_runas(early)) == _atom_key(_runas(late))
                        and _atom_key(early.runas_groups) == _atom_key(late.runas_groups))
                differs = (early.effective_tags != late.effective_tags) or (early.command.negated != late.command.negated)
                if same and not differs:
                    if late.index not in dup_reported:
                        dup_reported.add(late.index)
                        self.add("SL014", f"{late.command.display()} for {_who(late)} repeats the rule at {early.loc}",
                                 late.loc, related=[(early.loc, "first copy")])
                    continue
                if not differs:
                    continue
                cmd_covered = (late.command.kind == "all" and early.command.kind != "all") or _cmd_key(early) == _cmd_key(late)
                if (cmd_covered and _covers(late.users, early.users) and _covers(late.hosts, early.hosts)
                        and _runas_covers(late, early)):
                    shadow_by = late
            if shadow_by is not None:
                lost = sorted(early.effective_tags - shadow_by.effective_tags)
                what = f"its tags {', '.join(lost)}" if lost else "its tags"
                if early.command.negated != shadow_by.command.negated:
                    what = "its deny" if early.command.negated else "its allow"
                self.add("SL015", f"{early.command.display()} for {_who(early)}: {what} never apply because the later "
                                  f"rule at {shadow_by.loc} also matches and the last match wins",
                         early.loc, related=[(shadow_by.loc, "later matching rule")])

    # ----- Defaults -----
    def _defaults(self) -> None:
        use_pty_set = secure_path_set = False
        for entry in self.ex.defaults:
            scope = f" (Defaults{entry.scope_type}{','.join(m.name for m in entry.scope)})" if entry.scope_type else ""
            for p in entry.params:
                name = p.name
                if name == "env_reset" and p.negated:
                    self.add("SL009", f"env_reset is turned off{scope}", p.loc)
                elif name == "use_pty":
                    if p.negated:
                        self.add("SL010", f"use_pty is turned off{scope}", p.loc)
                    elif not entry.scope_type:
                        use_pty_set = True
                elif name == "authenticate" and p.negated:
                    self.add("SL019", f"authentication is turned off{scope}", p.loc)
                elif name == "setenv" and not p.negated and p.op is None:
                    self.add("SL008", f"Defaults setenv lets callers set any environment variable{scope}", p.loc)
                elif name == "env_keep" and p.op in ("=", "+=") and p.value:
                    bad = [v for v in p.value.split() if _dangerous_env(v)]
                    if bad:
                        self.add("SL007", f"env_keep keeps {', '.join(bad)}{scope}", p.loc)
                elif name == "secure_path" and p.op == "=" and not p.negated:
                    if not entry.scope_type:
                        secure_path_set = True
                    self._secure_path(p.value or "", p.loc, scope)
        if self.policy.fragment or not self.policy.files:
            return
        main = Loc(self.policy.files[0].logical)
        if not use_pty_set:
            self.add("SL010", "no global 'Defaults use_pty' (older sudo versions default to off)", main, "low")
        if not secure_path_set:
            self.add("SL011", "no global 'Defaults secure_path'", main, "low")

    def _secure_path(self, value: str, loc: Loc, scope: str) -> None:
        bad = [d or "(empty)" for d in value.split(":") if not d.startswith("/")]
        if bad:
            self.add("SL011", f"secure_path has unsafe entries {', '.join(bad)}{scope}", loc)
        for d in value.split(":"):
            if d.startswith("/") and self.manifest:
                for info, reason in writable_findings(self.manifest, PurePosixPath(d)):
                    self.add("SL011", f"secure_path directory {info.path} is {reason}{scope}", loc, "high")


def _dangerous_env(name: str) -> bool:
    name = name.strip().split("=", 1)[0]
    if any(ch in name for ch in "*?["):
        return any(fnmatch.fnmatchcase(d, name) for d in DANGEROUS_ENV)
    return name in DANGEROUS_ENV


def run_checks(policy: Policy, ex: Expanded, manifest: dict[PurePosixPath, PathInfo] | None = None) -> list[Finding]:
    return Checker(policy, ex, manifest).run()
