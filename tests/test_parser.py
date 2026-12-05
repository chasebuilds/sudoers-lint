from sudoers_lint.model import AliasDef, DefaultsEntry, Include, UserSpec
from sudoers_lint.parser import logical_lines, parse_text


def parse(text):
    return parse_text(text, "/etc/sudoers")


def test_continuation_keeps_physical_positions():
    p = parse("alice ALL = /bin/ls, " + chr(92) + "\n    /usr/bin/id\n")
    spec = p.entries[0]
    cmds = spec.privileges[0].cmnds
    assert [c.command.name for c in cmds] == ["/bin/ls", "/usr/bin/id"]
    assert (cmds[1].command.loc.line, cmds[1].command.loc.col) == (2, 5)


def test_escaped_trailing_backslash_is_not_continuation():
    lines = logical_lines("a b" + chr(92) * 2 + "\nc d\n")
    assert len(lines) == 2


def test_comments_and_uid():
    p = parse("# a comment\n#1000 ALL = /usr/bin/id # trailing\n")
    assert len(p.entries) == 1
    assert p.entries[0].users[0].name == "#1000"
    assert p.entries[0].privileges[0].cmnds[0].command.args is None


def test_crlf_line_endings():
    p = parse("alice ALL = /bin/ls\r\nbob ALL = /bin/id\r\n")
    assert not p.problems and len(p.entries) == 2


def test_aliases_with_colon_separated_definitions():
    p = parse("Cmnd_Alias A = /bin/ls, /bin/id : B = /bin/cat\nUser_Alias ADM = alice, %wheel, !mallory\n")
    defs = [e for e in p.entries if isinstance(e, AliasDef)]
    assert [(d.kind, d.name) for d in defs] == [("cmnd", "A"), ("cmnd", "B"), ("user", "ADM")]
    assert defs[2].members[2].negated


def test_invalid_alias_name_is_an_error():
    p = parse("User_Alias admins = alice\n")
    assert p.problems and "invalid alias name" in p.problems[0].message
    assert (p.problems[0].loc.line, p.problems[0].loc.col) == (1, 12)


def test_defaults_all_scopes():
    text = ("Defaults env_reset\nDefaults@web01 log_output\nDefaults:alice,bob !requiretty\n"
            "Defaults>root !set_logname\nDefaults!/usr/bin/less noexec\n")
    p = parse(text)
    assert not p.problems
    kinds = [(e.scope_type, [m.name for m in e.scope]) for e in p.entries if isinstance(e, DefaultsEntry)]
    assert kinds == [("", []), ("@", ["web01"]), (":", ["alice", "bob"]), (">", ["root"]), ("!", ["/usr/bin/less"])]


def test_defaults_values_quoted_and_operators():
    p = parse('Defaults env_keep += "LANG LC_ALL", secure_path="/usr/bin:/bin", !lecture, passwd_tries=3\n')
    params = p.entries[0].params
    assert [(x.name, x.op, x.value, x.negated) for x in params] == [
        ("env_keep", "+=", "LANG LC_ALL", False), ("secure_path", "=", "/usr/bin:/bin", False),
        ("lecture", None, None, True), ("passwd_tries", "=", "3", False)]


def test_tags_runas_and_options_inherit_across_commands():
    p = parse("bob ALL = (www-data:web) NOPASSWD: CWD=/srv /bin/a, /bin/b, PASSWD: /bin/c, (root) /bin/d\n")
    cmds = p.entries[0].privileges[0].cmnds
    assert [c.runas_users[0].name for c in cmds] == ["www-data", "www-data", "www-data", "root"]
    assert cmds[0].runas_groups[0].name == "web"
    assert [c.tags.get("auth") for c in cmds] == ["NOPASSWD", "NOPASSWD", "PASSWD", "PASSWD"]
    assert cmds[1].options == {"CWD": "/srv"}


def test_multiple_host_specs():
    p = parse("carol web01 = /bin/a : db01 = (postgres) /bin/b\n")
    privs = p.entries[0].privileges
    assert [h.hosts[0].name for h in privs] == ["web01", "db01"]


def test_digests_and_command_kinds():
    p = parse("dave ALL = sha256:abc, sha512:def /usr/bin/x, sudoedit /etc/motd, /usr/lib/plug/, ^/usr/bin/.*$, ALL, CMDS, rel\n")
    cmds = [c.command for c in p.entries[0].privileges[0].cmnds]
    assert cmds[0].digests == ("sha256:abc", "sha512:def")
    assert [c.kind for c in cmds] == ["path", "sudoedit", "dir", "regex", "all", "alias", "path"]


def test_escaped_characters_in_args():
    p = parse(r"erin ALL = /bin/chown root\:root /srv/x, /usr/bin/echo \*, /bin/cat /a\,b" + "\n")
    cmds = [c.command for c in p.entries[0].privileges[0].cmnds]
    assert cmds[0].args == r"root\:root /srv/x"
    assert cmds[1].args_mode == "fixed"
    assert cmds[2].args == r"/a\,b"


def test_empty_args_means_no_args():
    p = parse('frank ALL = /bin/ls ""\n')
    assert p.entries[0].privileges[0].cmnds[0].command.args_mode == "none"


def test_negation_in_lists():
    p = parse("ALL, !mallory ALL = ALL, !/bin/su\n")
    spec = p.entries[0]
    assert spec.users[1].negated and spec.privileges[0].cmnds[1].command.negated


def test_include_directives():
    p = parse('#include /etc/sudoers.local\n@includedir /etc/sudoers.d\n@include "with space"\n#includes is a comment\n')
    incs = [e for e in p.entries if isinstance(e, Include)]
    assert [(i.directive, i.path) for i in incs] == [
        ("#include", "/etc/sudoers.local"), ("@includedir", "/etc/sudoers.d"), ("@include", "with space")]


def test_parse_error_reports_line_and_column():
    p = parse("alice ALL = /bin/ls\nbob ALL = (root /bin/id\ncarol ALL = NOPASWD: /bin/ls\n")
    assert len(p.entries) == 1
    locs = [(x.loc.line, x.loc.col) for x in p.problems]
    assert locs[0][0] == 2 and locs[1] == (3, 13)
    assert "unknown tag 'NOPASWD'" in p.problems[1].message


def test_unterminated_quote():
    p = parse('Defaults secure_path="/usr/bin\n')
    assert p.problems and "unterminated" in p.problems[0].message


def test_userspec_types():
    p = parse("%admin, %:domain^users, +ops ALL = ALL\n")
    assert isinstance(p.entries[0], UserSpec)
    assert [m.name for m in p.entries[0].users] == ["%admin", "%:domain^users", "+ops"]
