"""'What can this user run?' over the effective rule table, using sudo's last-match semantics."""

from __future__ import annotations

from dataclasses import dataclass, field

from .expand import Atom, Expanded, Rule

UNKNOWN_PREFIXES = ("+", "%:", "#")


@dataclass
class Explanation:
    user: str
    host: str | None
    groups: list[str]
    rules: list[tuple[Rule, bool]] = field(default_factory=list)  # (rule, allowed)
    defaults: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "user": self.user,
            "host": self.host,
            "groups": self.groups,
            "rules": [{**r.to_dict(), "allowed": allowed} for r, allowed in self.rules],
            "defaults": self.defaults,
            "notes": self.notes,
        }


def _list_match(atoms: tuple[Atom, ...], test) -> bool | None:
    """sudo checks list members from the end and the first hit decides, so the last match wins."""
    for atom in reversed(atoms):
        if test(atom.name):
            return not atom.negated
    return None


def explain(ex: Expanded, user: str, groups: dict[str, set[str]], host: str | None = None) -> Explanation:
    member_of = sorted(g for g, users in groups.items() if user in users)
    out = Explanation(user, host, member_of)
    unknown: set[str] = set()

    def user_test(name: str) -> bool:
        if name == "ALL" or name == user:
            return True
        if name.startswith("%") and not name.startswith("%:"):
            return name[1:] in member_of
        if name.startswith(UNKNOWN_PREFIXES):
            unknown.add(name)
        return False

    def host_test(name: str) -> bool:
        if name == "ALL" or host is None:
            return True
        if name.startswith("+") or "/" in name or name.replace(".", "").isdigit():
            unknown.add(name)
            return False
        return name.lower() == host.lower() or name.lower().split(".")[0] == host.lower()

    for rule in ex.rules:
        if not _list_match(rule.users, user_test):
            continue
        if not _list_match(rule.hosts, host_test):
            continue
        out.rules.append((rule, not rule.command.negated))

    for entry in ex.defaults:
        if entry.scope_type == ":" and _list_match(
                tuple(Atom(m.name, m.negated) for m in entry.scope), user_test):
            out.defaults.append(f"{entry.loc}: " + ", ".join(
                ("!" if p.negated else "") + p.name + (f" {p.op} {p.value}" if p.op else "") for p in entry.params))
    if unknown:
        out.notes.append("not evaluated (netgroups, non-Unix groups, uids or IP ranges): " + ", ".join(sorted(unknown)))
    if host is None:
        out.notes.append("no --host given: rules for every host are listed")
    if not groups:
        out.notes.append("no --groups file given: %group entries only match if a groups file lists the user")
    return out


def render_text(exp: Explanation) -> str:
    lines = [f"user {exp.user}" + (f" on host {exp.host}" if exp.host else "")
             + (f" (groups: {', '.join(exp.groups)})" if exp.groups else "")]
    if not exp.rules:
        lines.append("  no matching rules: this user cannot run anything through sudo")
    for rule, allowed in exp.rules:
        verb = "ALLOW" if allowed else "DENY "
        tags = f" [{', '.join(sorted(rule.tags.values()))}]" if rule.tags else ""
        hosts = ", ".join(a.display() for a in rule.hosts)
        via = f" via {' > '.join(rule.via)}" if rule.via else ""
        lines.append(f"  {verb} {rule.command.display()} as ({rule.runas_display()}) on {hosts}{tags}  "
                     f"{rule.loc}{via}")
    if exp.rules:
        lines.append("  When two lines match the same command, the later line decides (last match wins).")
    for d in exp.defaults:
        lines.append(f"  Defaults for this user: {d}")
    for note in exp.notes:
        lines.append(f"  note: {note}")
    return "\n".join(lines)
