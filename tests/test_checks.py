import pytest
from conftest import ids

MANIFEST = """
[[paths]]
path = "/opt/app/run.sh"
owner = "deploy"
mode = "0755"
[[paths]]
path = "/opt/shared"
owner = "root"
mode = "0777"
[[paths]]
path = "/opt/tools/job.py"
owner = "root"
mode = "0666"
[[paths]]
path = "/usr/local/bin/ok"
owner = "root"
mode = "0755"
[[paths]]
path = "/opt/grp"
owner = "root"
group = "root"
mode = "0775"
"""


@pytest.mark.parametrize("line,expected", [
    ("a ALL=(ALL) NOPASSWD: ALL", ["SL001"]),
    ("a ALL=(ALL:ALL) ALL", ["SL002"]),
    ("a ALL=(root) /usr/bin/vim", ["SL003"]),
    ("a ALL=(root) /usr/bin/less /var/log/syslog", ["SL003"]),
    ("a ALL=(root) /usr/bin/find /var/log -name x.log", []),
    ("a ALL=(root) /usr/bin/find", ["SL003"]),
    ("a ALL=(root) /usr/bin/systemctl restart nginx", []),
    ("a ALL=(root) /usr/bin/systemctl status nginx", ["SL003"]),
    ("a ALL=(root) /usr/bin/python3.11", ["SL003"]),
    ("a ALL=(root) /usr/bin/vim.basic /etc/motd", ["SL003"]),
    ("a ALL=(root) sudoedit /etc/motd", []),
    ("a ALL=(root) /bin/cat /var/log/*", ["SL004"]),
    ("a ALL=(root) /usr/bin/echo \\*", []),
    ("a ALL=(root) /usr/lib/plugins/", ["SL004"]),
    ("a ALL=(root) /usr/bin/l?", ["SL004"]),
    ("a ALL=(root) ^/usr/bin/[a-z]+$", ["SL004"]),
    ("a ALL=(root) backup.sh", ["SL005"]),
    ("a ALL=(root) SETENV: /usr/local/bin/report", ["SL008"]),
    ("a ALL=(ALL) /usr/bin/id", ["SL013"]),
    ("a ALL=(postgres) /usr/bin/id", []),
    ("a ALL=(root) MISSING", ["SL018"]),
    ("a ALL=(root) /bin/ls\na ALL=(root) /bin/ls", ["SL014"]),
])
def test_single_line_rules(lint, line, expected):
    assert ids(lint(line + "\n")) == expected


def test_shell_is_critical_and_noexec_lowers_editor(lint):
    res = lint("a ALL=(root) /bin/bash\nb ALL=(root) NOEXEC: /usr/bin/vim\nc ALL=(root) NOEXEC: /usr/bin/python3\n")
    sev = {f.loc.line: f.severity for f in res.findings}
    assert sev == {1: "critical", 2: "medium", 3: "high"}


def test_escape_detected_through_alias_with_location_at_use(lint):
    res = lint("Cmnd_Alias ED = /usr/bin/nano\n\na ALL=(root) ED\n")
    f = res.findings[0]
    assert (f.rule_id, f.loc.line) == ("SL003", 3)
    assert "via ED" in f.message


def test_negation_blacklist_and_alias(lint):
    res = lint("Cmnd_Alias SH = /bin/sh, /bin/bash\nh ALL = ALL, !SH, !/bin/su\n")
    assert ids(res) == ["SL002", "SL012", "SL012", "SL012"]


def test_negation_blacklist_across_lines(lint):
    res = lint("h ALL = (ALL) ALL\nh ALL = (ALL) !/usr/bin/passwd\n")
    assert ids(res, 2) == ["SL012"]


def test_negated_command_without_all_is_fine(lint):
    assert ids(lint("h ALL = /usr/bin/systemctl restart a, !/usr/bin/systemctl restart b\n")) == []


def test_shadowed_by_broader_later_rule(lint):
    res = lint("d ALL=(root) NOPASSWD: /usr/bin/w\nd ALL=(ALL) ALL\n")
    assert ids(res, 1) == ["SL015"]
    msg = next(f for f in res.findings if f.rule_id == "SL015").message
    assert "NOPASSWD" in msg and "last match wins" in msg


def test_shadow_same_command_different_tags(lint):
    res = lint("d ALL=(root) NOPASSWD: /usr/bin/w\nd ALL=(root) /usr/bin/w\n")
    assert ids(res) == ["SL015"]


def test_explicit_default_tag_is_not_a_difference(lint):
    res = lint("d ALL=(root) /usr/bin/w\nd ALL=(root) PASSWD: /usr/bin/w\n")
    assert ids(res) == ["SL014"]


def test_specific_after_broad_is_not_shadowed(lint):
    res = lint("d ALL=(ALL) ALL\nd ALL=(root) NOPASSWD: /usr/bin/w\n")
    assert ids(res) == ["SL002"]


def test_different_hosts_do_not_shadow(lint):
    assert ids(lint("d web = NOPASSWD: /usr/bin/w\nd db = /usr/bin/w\n")) == []


def test_defaults_findings(lint):
    text = ('Defaults !env_reset\nDefaults:bob env_keep += "LD_PRELOAD LANG"\nDefaults env_keep -= "LD_PRELOAD"\n'
            'Defaults !use_pty\nDefaults !authenticate\nDefaults setenv\nDefaults secure_path="/usr/bin:.:bin"\n'
            'Defaults env_keep = "LD_*"\n')
    res = lint(text)
    assert [(f.loc.line, f.rule_id) for f in res.findings] == [
        (1, "SL009"), (2, "SL007"), (4, "SL010"), (5, "SL019"), (6, "SL008"), (7, "SL011"), (8, "SL007")]


def test_missing_global_defaults_reported_unless_fragment(lint):
    res = lint("a ALL = /bin/ls\n", fragment=False)
    assert [(f.loc.line, f.rule_id, f.severity) for f in res.findings] == [(0, "SL010", "low"), (0, "SL011", "low")]
    res = lint('Defaults use_pty, secure_path="/usr/bin:/bin"\n', fragment=False)
    assert ids(res) == []


def test_scoped_use_pty_does_not_count_as_global(lint):
    res = lint("Defaults:bob use_pty\nDefaults secure_path=/usr/bin\n", fragment=False)
    assert ids(res) == ["SL010"]


def test_manifest_writable_paths(lint):
    text = ("a ALL = /opt/app/run.sh\nb ALL = /opt/shared/x\nc ALL = /usr/bin/python3 /opt/tools/job.py\n"
            "d ALL = /usr/local/bin/ok\ne ALL = /opt/grp/tool\n")
    res = lint(text, manifest=MANIFEST)
    assert [(f.loc.line, f.rule_id) for f in res.findings] == [(1, "SL006"), (2, "SL006"), (3, "SL006")]


def test_secure_path_writable_dir(lint):
    res = lint('Defaults secure_path="/opt/shared:/usr/bin"\n', manifest=MANIFEST)
    assert [(f.rule_id, f.severity) for f in res.findings] == [("SL011", "high")]


def test_parse_and_include_problems_become_findings(lint):
    res = lint("a ALL = (root /bin/id\n#include /etc/missing\n")
    assert [(f.loc.line, f.rule_id) for f in res.findings] == [(1, "SL016"), (2, "SL017")]


def test_undefined_user_and_runas_alias(lint):
    res = lint("ADMINS ALL = (OPS) /bin/ls\n")
    assert ids(res) == ["SL018", "SL018"]


def test_alias_self_reference(lint):
    res = lint("Cmnd_Alias A = /bin/ls, B\nCmnd_Alias B = A\nx ALL = A\n")
    assert "SL018" in ids(res)


def test_redefined_alias(lint):
    res = lint("Cmnd_Alias A = /bin/ls\nCmnd_Alias A = /bin/id\n")
    assert ids(res) == ["SL014"]
