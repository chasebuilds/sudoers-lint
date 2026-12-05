"""Hand-written parser for the sudoers grammar.

Works one logical line at a time (after joining backslash continuations), keeping a map from
every character back to its physical line and column so errors and findings point at file:line:col.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .model import (
    ALIAS_NAME,
    AliasDef,
    CmndSpec,
    Command,
    DefaultParam,
    DefaultsEntry,
    Entry,
    Include,
    Loc,
    Member,
    Privilege,
    Problem,
    UserSpec,
    unescape,
)

TAG_GROUPS = {
    "PASSWD": "auth", "NOPASSWD": "auth",
    "EXEC": "exec", "NOEXEC": "exec",
    "SETENV": "setenv", "NOSETENV": "setenv",
    "LOG_INPUT": "log_input", "NOLOG_INPUT": "log_input",
    "LOG_OUTPUT": "log_output", "NOLOG_OUTPUT": "log_output",
    "MAIL": "mail", "NOMAIL": "mail",
    "FOLLOW": "follow", "NOFOLLOW": "follow",
    "INTERCEPT": "intercept", "NOINTERCEPT": "intercept",
}
OPTIONS = {"ROLE", "TYPE", "CWD", "CHROOT", "NOTBEFORE", "NOTAFTER", "TIMEOUT", "APPARMOR_PROFILE", "PRIVS", "LIMITPRIVS"}
DIGEST_RE = re.compile(r"(sha224|sha256|sha384|sha512):")
ALIAS_KW = {"User_Alias": "user", "Runas_Alias": "runas", "Host_Alias": "host", "Cmnd_Alias": "cmnd", "Cmd_Alias": "cmnd"}
INCLUDE_RE = re.compile(r"[ \t]*([#@]include(?:dir)?)[ \t]+(\S.*?)[ \t]*\Z")
DEFAULTS_RE = re.compile(r"Defaults(?![A-Za-z0-9_])([@:!>])?")
PARAM_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
TAG_RE = re.compile(r"([A-Z_]+):")
OPTION_RE = re.compile(r"([A-Z_]+)=")
NAME_STOPS = ",=:()"


class ParseError(Exception):
    def __init__(self, message: str, loc: Loc):
        super().__init__(message)
        self.message = message
        self.loc = loc


@dataclass
class LogicalLine:
    text: str
    pos: list[tuple[int, int]]
    first_line: int


@dataclass
class ParsedFile:
    entries: list[Entry]
    problems: list[Problem]


def _strip_comment(raw: str, at_start: bool) -> tuple[str, bool]:
    """Return (text without comment, had_comment). '#' followed by a digit is a uid, not a comment."""
    in_quote = False
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch == "\\":
            i += 2
            continue
        if ch == '"':
            in_quote = not in_quote
        elif ch == "#" and not in_quote:
            if at_start and not raw[:i].strip() and INCLUDE_RE.match(raw[i:]):
                return raw, False
            if i + 1 < len(raw) and raw[i + 1].isdigit():
                i += 1
                continue
            return raw[:i], True
        i += 1
    return raw, False


def _continues(body: str) -> bool:
    n = len(body) - len(body.rstrip("\\"))
    return n % 2 == 1


def logical_lines(text: str) -> list[LogicalLine]:
    out: list[LogicalLine] = []
    buf: list[str] = []
    pos: list[tuple[int, int]] = []
    start: int | None = None
    for ln, raw in enumerate(text.splitlines(), 1):
        body, had_comment = _strip_comment(raw, at_start=not buf)
        if start is None:
            start = ln
        cont = not had_comment and _continues(body)
        if cont:
            body = body[:-1]
        for i, ch in enumerate(body):
            buf.append(ch)
            pos.append((ln, i + 1))
        if cont:
            buf.append(" ")
            pos.append((ln, len(body) + 1))
            continue
        out.append(LogicalLine("".join(buf), pos, start))
        buf, pos, start = [], [], None
    if buf and start is not None:
        out.append(LogicalLine("".join(buf), pos, start))
    return out


class _Scanner:
    def __init__(self, ll: LogicalLine, file: str):
        self.s = ll.text
        self.pos = ll.pos
        self.first_line = ll.first_line
        self.file = file
        self.p = 0
        self.n = len(self.s)

    def loc(self, i: int | None = None) -> Loc:
        i = self.p if i is None else i
        if i < len(self.pos):
            line, col = self.pos[i]
        elif self.pos:
            line, col = self.pos[-1][0], self.pos[-1][1] + 1
        else:
            line, col = self.first_line, 1
        return Loc(self.file, line, col)

    def err(self, msg: str, i: int | None = None) -> ParseError:
        return ParseError(msg, self.loc(i))

    def ws(self) -> None:
        while self.p < self.n and self.s[self.p] in " \t\r\f\v":
            self.p += 1

    def peek(self) -> str:
        self.ws()
        return self.s[self.p] if self.p < self.n else ""

    def eof(self) -> bool:
        self.ws()
        return self.p >= self.n

    def expect(self, ch: str) -> None:
        if self.peek() != ch:
            found = self.s[self.p] if self.p < self.n else "end of line"
            raise self.err(f"expected '{ch}', found '{found}'")
        self.p += 1

    def word(self, stops: str = NAME_STOPS, what: str = "name", skip_ws: bool = True) -> str:
        if skip_ws:
            self.ws()
        start = self.p
        if self.s.startswith("%:", self.p):
            self.p += 2
        while self.p < self.n:
            ch = self.s[self.p]
            if ch == "\\" and self.p + 1 < self.n:
                self.p += 2
                continue
            if ch in " \t\r\f\v" or ch in stops:
                break
            self.p += 1
        if self.p == start:
            found = self.s[self.p] if self.p < self.n else "end of line"
            raise self.err(f"expected {what}, found '{found}'")
        return self.s[start:self.p]

    def quoted(self) -> str:
        start = self.p
        self.p += 1
        while self.p < self.n:
            ch = self.s[self.p]
            if ch == "\\":
                self.p += 2
                continue
            if ch == '"':
                self.p += 1
                return unescape(self.s[start + 1:self.p - 1])
            self.p += 1
        raise self.err("unterminated quoted string", start)

    def bangs(self) -> bool:
        neg = False
        while self.peek() == "!":
            self.p += 1
            neg = not neg
        return neg

    def member_list(self, what: str, skip_ws: bool = True, stops: str = NAME_STOPS) -> list[Member]:
        items = []
        while True:
            if skip_ws:
                self.ws()
            start = self.p
            neg = False
            while self.p < self.n and self.s[self.p] == "!":
                self.p += 1
                neg = not neg
                if skip_ws:
                    self.ws()
            raw = self.word(stops=stops, what=what, skip_ws=False)
            items.append(Member(unescape(raw), neg, self.loc(start)))
            if skip_ws:
                self.ws()
            if self.p < self.n and self.s[self.p] == ",":
                self.p += 1
                continue
            return items

    # ----- commands -----
    def command(self) -> Command:
        self.ws()
        start = self.p
        neg = self.bangs()
        self.ws()
        digests: list[str] = []
        while True:
            m = DIGEST_RE.match(self.s, self.p)
            if not m:
                break
            self.p = m.end()
            value = self.word(stops=",:", what="digest value", skip_ws=False)
            digests.append(f"{m.group(1)}:{value}")
            save = self.p
            self.ws()
            if self.p < self.n and self.s[self.p] == ",":
                self.p += 1
                self.ws()
                if DIGEST_RE.match(self.s, self.p):
                    continue
                self.p = save
            self.ws()
            break
        cstart = self.p
        raw = self.word(stops=",:", what="command")
        q = self.p
        while q < self.n:
            ch = self.s[q]
            if ch == "\\" and q + 1 < self.n:
                q += 2
                continue
            if ch in ",:":
                break
            q += 1
        args = self.s[self.p:q].strip() or None
        self.p = q
        loc = self.loc(start)
        if raw == "ALL":
            kind, name = "all", "ALL"
        elif ALIAS_NAME.match(raw):
            kind, name = "alias", raw
        elif raw == "sudoedit":
            kind, name = "sudoedit", raw
        elif raw.startswith("^"):
            kind, name = "regex", raw
        elif raw.endswith("/") and raw.startswith("/"):
            kind, name = "dir", unescape(raw)
        else:
            kind, name = "path", unescape(raw)
        if kind in ("all", "alias") and args is not None:
            raise self.err(f"'{raw}' cannot take arguments", cstart)
        if kind in ("all", "alias") and digests:
            raise self.err("a digest must be followed by a command path", cstart)
        return Command(kind, name, args, neg, loc, tuple(digests))

    def command_list(self) -> list[Command]:
        cmds = [self.command()]
        while self.peek() == ",":
            self.p += 1
            cmds.append(self.command())
        return cmds

    def runas(self) -> tuple[list[Member] | None, list[Member] | None]:
        self.expect("(")
        users: list[Member] | None = []
        groups: list[Member] | None = None
        if self.peek() not in (":", ")"):
            users = self.member_list("runas user")
        if self.peek() == ":":
            self.p += 1
            if self.peek() != ")":
                groups = self.member_list("runas group")
        self.expect(")")
        return users, groups


def _parse_alias(sc: _Scanner, keyword: str, loc: Loc) -> list[AliasDef]:
    kind = ALIAS_KW[keyword]
    sc.p = len(keyword)
    defs = []
    while True:
        sc.ws()
        nstart = sc.p
        name = sc.word(what="alias name")
        if not ALIAS_NAME.match(name) or name == "ALL":
            raise sc.err(f"invalid alias name '{name}' (must be uppercase letters, digits and _)", nstart)
        sc.expect("=")
        dloc = sc.loc(nstart)
        if kind == "cmnd":
            defs.append(AliasDef(kind, name, commands=sc.command_list(), loc=dloc))
        else:
            defs.append(AliasDef(kind, name, members=sc.member_list(f"{kind} name"), loc=dloc))
        if sc.peek() == ":":
            sc.p += 1
            continue
        break
    if not sc.eof():
        raise sc.err("unexpected text after alias definition")
    return defs


def _parse_defaults(sc: _Scanner, m: re.Match, loc: Loc) -> DefaultsEntry:
    scope_type = m.group(1) or ""
    sc.p = m.end()
    scope: list[Member] = []
    if scope_type:
        stops = "," if scope_type == "!" else ",=:()"
        scope = sc.member_list("Defaults scope", skip_ws=False, stops=stops)
    if sc.p < sc.n and sc.s[sc.p] not in " \t":
        raise sc.err("expected whitespace after Defaults")
    params = []
    while True:
        sc.ws()
        pstart = sc.p
        neg = sc.bangs()
        sc.ws()
        nm = PARAM_NAME.match(sc.s, sc.p)
        if not nm:
            raise sc.err("expected a Defaults parameter name")
        sc.p = nm.end()
        sc.ws()
        op = value = None
        for candidate in ("+=", "-=", "="):
            if sc.s.startswith(candidate, sc.p):
                op = candidate
                sc.p += len(candidate)
                break
        if op:
            if neg:
                raise sc.err(f"'!{nm.group(0)}' cannot take a value", pstart)
            sc.ws()
            value = sc.quoted() if sc.p < sc.n and sc.s[sc.p] == '"' else unescape(sc.word(stops=",", what="value", skip_ws=False))
        params.append(DefaultParam(nm.group(0), op, value, neg, sc.loc(pstart)))
        if sc.peek() == ",":
            sc.p += 1
            continue
        break
    if not sc.eof():
        raise sc.err("unexpected text in Defaults line")
    return DefaultsEntry(scope_type, scope, params, loc)


def _parse_userspec(sc: _Scanner, loc: Loc) -> UserSpec:
    users = sc.member_list("user name")
    privileges = []
    while True:
        hosts = sc.member_list("host name")
        sc.expect("=")
        runas_users: list[Member] | None = None
        runas_groups: list[Member] | None = None
        tags: dict[str, str] = {}
        options: dict[str, str] = {}
        cmnds = []
        while True:
            if sc.peek() == "(":
                runas_users, runas_groups = sc.runas()
            while True:
                sc.ws()
                om = OPTION_RE.match(sc.s, sc.p)
                if om and om.group(1) in OPTIONS:
                    sc.p = om.end()
                    if sc.p < sc.n and sc.s[sc.p] == '"':
                        options[om.group(1)] = sc.quoted()
                    else:
                        options[om.group(1)] = unescape(sc.word(stops=",:", what="option value", skip_ws=False))
                    continue
                tm = TAG_RE.match(sc.s, sc.p)
                if tm and not DIGEST_RE.match(sc.s, sc.p):
                    tag = tm.group(1)
                    if tag not in TAG_GROUPS:
                        raise sc.err(f"unknown tag '{tag}'")
                    tags[TAG_GROUPS[tag]] = tag
                    sc.p = tm.end()
                    continue
                break
            cmd = sc.command()
            cmnds.append(CmndSpec(runas_users, runas_groups, dict(tags), dict(options), cmd))
            if sc.peek() == ",":
                sc.p += 1
                continue
            break
        privileges.append(Privilege(hosts, cmnds))
        if sc.peek() == ":":
            sc.p += 1
            continue
        break
    if not sc.eof():
        raise sc.err("unexpected text after user specification")
    return UserSpec(users, privileges, loc)


def _parse_include(m: re.Match, ll: LogicalLine, file: str) -> Include:
    raw = m.group(2)
    path = unescape(raw[1:-1]) if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2 else unescape(raw)
    first = ll.pos[0] if ll.pos else (ll.first_line, 1)
    col = first[1] + m.start(1)
    return Include(m.group(1), path, Loc(file, first[0], col))


def parse_text(text: str, file: str) -> ParsedFile:
    entries: list[Entry] = []
    problems: list[Problem] = []
    for ll in logical_lines(text):
        if not ll.text.strip():
            continue
        inc = INCLUDE_RE.match(ll.text)
        if inc:
            entries.append(_parse_include(inc, ll, file))
            continue
        sc = _Scanner(ll, file)
        sc.ws()
        loc = sc.loc()
        rest = ll.text[sc.p:]
        try:
            first = re.match(r"[A-Za-z_]+", rest)
            if first and first.group(0) in ALIAS_KW:
                sc.s, sc.pos, sc.n = rest, ll.pos[sc.p:], len(rest)
                entries.extend(_parse_alias(sc, first.group(0), loc))
                continue
            dm = DEFAULTS_RE.match(rest)
            if dm:
                sc.s, sc.pos, sc.n, sc.p = rest, ll.pos[sc.p:], len(rest), 0
                entries.append(_parse_defaults(sc, dm, loc))
                continue
            entries.append(_parse_userspec(sc, loc))
        except ParseError as e:
            problems.append(Problem("parse", e.message, e.loc, "high"))
    return ParsedFile(entries, problems)
