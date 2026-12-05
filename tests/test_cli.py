import json
from pathlib import Path

from conftest import write

from sudoers_lint.cli import main

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def test_check_exit_codes(tmp_path, capsys):
    clean = write(tmp_path, "clean", "a ALL = (root) /usr/bin/systemctl restart nginx\n")
    assert main(["check", str(clean), "--fragment"]) == 0
    risky = write(tmp_path, "risky", "a ALL = (ALL) NOPASSWD: ALL\n")
    assert main(["check", str(risky), "--fragment"]) == 1
    assert main(["check", str(risky), "--fragment", "--fail-on", "never"]) == 0
    assert main(["check", str(tmp_path / "missing")]) == 2
    capsys.readouterr()


def test_min_severity_filters(tmp_path, capsys):
    p = write(tmp_path, "s", "a ALL = (ALL) /usr/bin/id\n")
    main(["check", str(p), "--min-severity", "high", "--format", "json"])
    assert json.loads(capsys.readouterr().out)["findings"] == []


def test_formats_to_files(tmp_path):
    p = write(tmp_path, "s", "a ALL = (ALL) ALL\n")
    for fmt in ("json", "sarif", "html", "text"):
        out = tmp_path / "out" / f"r.{fmt}"
        main(["check", str(p), "--format", fmt, "-o", str(out)])
        assert out.read_text(encoding="utf-8").strip()


def test_examples_end_to_end(capsys):
    code = main(["check", str(EXAMPLES / "etc" / "sudoers"), "--root", str(EXAMPLES),
                 "--manifest", str(EXAMPLES / "manifest.toml"), "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 1
    rules = {f["rule"] for f in data["findings"]}
    assert {"SL002", "SL003", "SL006", "SL012", "SL015", "SL017"} <= rules
    assert "/etc/extra/backup" in [f["path"] for f in data["files"]]


def test_explain_cli(capsys):
    code = main(["explain", "erin", "-f", str(EXAMPLES / "etc" / "sudoers"), "--root", str(EXAMPLES),
                 "--groups", str(EXAMPLES / "group"), "--json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 0 and data["groups"] == ["wheel"] and data["rules"][0]["command"] == "ALL"


def test_rules_catalog(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert all(f"SL0{n:02d}" in out for n in range(1, 20))


def test_groups_json_format(tmp_path, capsys):
    s = write(tmp_path, "s", "%ops ALL = /bin/ls\n")
    g = write(tmp_path, "g.json", '{"ops": ["kim"]}')
    main(["explain", "kim", "-f", str(s), "--groups", str(g)])
    assert "ALLOW /bin/ls" in capsys.readouterr().out


def test_bad_manifest_is_exit_2(tmp_path, capsys):
    s = write(tmp_path, "s", "a ALL = /bin/ls\n")
    m = write(tmp_path, "m.toml", '[[paths]]\npath = "relative"\n')
    assert main(["check", str(s), "--manifest", str(m)]) == 2
    capsys.readouterr()
