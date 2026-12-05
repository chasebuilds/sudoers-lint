from sudoers_lint.explain import explain, render_text

TEXT = """User_Alias ADMINS = %wheel, !mallory
Host_Alias WEB = web01, web02
ADMINS ALL = (ALL) ALL
bob WEB = (root) NOPASSWD: /usr/bin/systemctl restart nginx
bob ALL = (root) /usr/bin/id, !/usr/bin/passwd
ALL, !bob db01 = /usr/bin/uptime
Defaults:bob !lecture
"""

GROUPS = {"wheel": {"alice", "mallory"}}


def test_group_and_negated_member(lint):
    ex = lint(TEXT).expanded
    alice = explain(ex, "alice", GROUPS)
    assert [r.command.display() for r, _ in alice.rules] == ["ALL", "/usr/bin/uptime"]
    mallory = explain(ex, "mallory", GROUPS)
    assert [r.command.display() for r, _ in mallory.rules] == ["/usr/bin/uptime"]


def test_host_filter_and_deny(lint):
    ex = lint(TEXT).expanded
    on_web = explain(ex, "bob", GROUPS, host="web01")
    assert [(r.command.display(), allowed) for r, allowed in on_web.rules] == [
        ("/usr/bin/systemctl restart nginx", True), ("/usr/bin/id", True), ("!/usr/bin/passwd", False)]
    on_db = explain(ex, "bob", GROUPS, host="db01")
    assert [r.command.display() for r, _ in on_db.rules] == ["/usr/bin/id", "!/usr/bin/passwd"]
    text = render_text(on_web)
    assert "DENY" in text and "last match wins" in text
    assert any("!lecture" in d for d in on_web.defaults)


def test_unknown_user_gets_nothing(lint):
    ex = lint("alice ALL = /bin/ls\n").expanded
    out = explain(ex, "zed", {})
    assert not out.rules and "cannot run anything" in render_text(out)
    assert out.to_dict()["rules"] == []
