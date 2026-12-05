from pathlib import PurePosixPath

from conftest import write

from sudoers_lint.loader import includedir_skips, load


def kinds(policy):
    return sorted(p.kind for p in policy.problems)


def test_includedir_order_and_skips(tmp_path):
    write(tmp_path, "etc/sudoers", "@includedir /etc/sudoers.d\n")
    write(tmp_path, "etc/sudoers.d/20-b", "b ALL = /bin/b\n")
    write(tmp_path, "etc/sudoers.d/10-a", "a ALL = /bin/a\n")
    write(tmp_path, "etc/sudoers.d/30.conf", "c ALL = ALL\n")
    write(tmp_path, "etc/sudoers.d/40-d~", "d ALL = ALL\n")
    policy = load([tmp_path / "etc/sudoers"], root=tmp_path)
    assert [f.logical for f in policy.files] == ["/etc/sudoers", "/etc/sudoers.d/10-a", "/etc/sudoers.d/20-b"]
    assert kinds(policy) == ["include-skipped", "include-skipped"]
    assert [e.users[0].name for e in policy.entries] == ["a", "b"]


def test_includedir_skip_rule():
    assert includedir_skips("x.conf") and includedir_skips("x~") and not includedir_skips("10-admins")


def test_relative_include_resolves_against_including_file(tmp_path):
    write(tmp_path, "etc/sudoers", "@include sub/extra\n")
    write(tmp_path, "etc/sub/extra", "@include ../more\n")
    write(tmp_path, "etc/more", "x ALL = /bin/x\n")
    policy = load([tmp_path / "etc/sudoers"], root=tmp_path)
    assert [f.logical for f in policy.files] == ["/etc/sudoers", "/etc/sub/extra", "/etc/more"]
    assert policy.files[2].parent == "/etc/sub/extra"
    assert not policy.problems


def test_include_cycle_detected(tmp_path):
    write(tmp_path, "etc/sudoers", "#include /etc/a\n")
    write(tmp_path, "etc/a", "#include /etc/b\n")
    write(tmp_path, "etc/b", "#include /etc/a\nb ALL = /bin/b\n")
    policy = load([tmp_path / "etc/sudoers"], root=tmp_path)
    assert kinds(policy) == ["include-cycle"]
    cyc = policy.problems[0]
    assert (cyc.loc.file, cyc.loc.line) == ("/etc/b", 1)
    assert len(policy.entries) == 1


def test_self_include_is_a_cycle(tmp_path):
    write(tmp_path, "etc/sudoers", "@include sudoers\n")
    assert kinds(load([tmp_path / "etc/sudoers"], root=tmp_path)) == ["include-cycle"]


def test_diamond_include_is_not_a_cycle(tmp_path):
    write(tmp_path, "etc/sudoers", "@include a\n@include b\n")
    write(tmp_path, "etc/a", "@include common\n")
    write(tmp_path, "etc/b", "@include common\n")
    write(tmp_path, "etc/common", "c ALL = /bin/c\n")
    policy = load([tmp_path / "etc/sudoers"], root=tmp_path)
    assert not policy.problems and len(policy.entries) == 2


def test_missing_include_and_missing_dir(tmp_path):
    write(tmp_path, "etc/sudoers", "#include /etc/nope\n#includedir /etc/nodir\n")
    policy = load([tmp_path / "etc/sudoers"], root=tmp_path)
    sev = {p.kind: p.severity for p in policy.problems}
    assert sev == {"include-missing": "info"} or sorted(p.severity for p in policy.problems) == ["info", "medium"]


def test_absolute_include_cannot_escape_root(tmp_path):
    root = tmp_path / "root"
    write(root, "etc/sudoers", "@include /../../outside\n")
    write(tmp_path, "outside", "evil ALL = ALL\n")
    policy = load([root / "etc/sudoers"], root=root)
    assert not policy.entries
    assert policy.problems[0].kind == "include-missing"


def test_hostname_substitution(tmp_path):
    write(tmp_path, "etc/sudoers", "@include /etc/sudoers.%h\n")
    write(tmp_path, "etc/sudoers.web01", "w ALL = /bin/w\n")
    assert load([tmp_path / "etc/sudoers"], root=tmp_path, hostname="web01").entries
    unresolved = load([tmp_path / "etc/sudoers"], root=tmp_path)
    assert unresolved.problems[0].severity == "info"


def test_directory_on_command_line(tmp_path):
    write(tmp_path, "etc/sudoers.d/a", "a ALL = /bin/a\n")
    write(tmp_path, "etc/sudoers.d/b.bak", "b ALL = ALL\n")
    policy = load([tmp_path / "etc/sudoers.d"], root=tmp_path)
    assert [f.logical for f in policy.files] == ["/etc/sudoers.d/a"]


def test_logical_paths_are_posix(tmp_path):
    write(tmp_path, "etc/sudoers", "x ALL = /bin/x\n")
    policy = load([tmp_path / "etc/sudoers"], root=tmp_path)
    assert "\\" not in policy.entries[0].loc.file
    assert PurePosixPath(policy.files[0].logical).is_absolute()


def test_without_root_uses_given_path(tmp_path):
    p = write(tmp_path, "sudoers", "x ALL = /bin/x\n")
    policy = load([p])
    assert policy.files[0].logical == p.as_posix()
