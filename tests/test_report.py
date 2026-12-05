import json
import re

from sudoers_lint.report import to_html, to_json, to_sarif, to_text

TEXT = 'a ALL=(ALL) NOPASSWD: ALL\nb ALL=(root) /usr/bin/vim\nc ALL = (root /x\nd ALL = /usr/bin/printf </script><b>\n'


def test_text_has_locations(lint):
    out = to_text(lint(TEXT))
    assert "/etc/sudoers:1:" in out and "SL001" in out and "effective rule" in out


def test_json_shape(lint):
    data = json.loads(to_json(lint(TEXT)))
    assert data["summary"]["findings"] == len(data["findings"])
    assert {"rule", "severity", "file", "line", "col", "message"} <= set(data["findings"][0])
    assert data["rules"][0]["users"] == ["a"]


def test_sarif_2_1_0(lint):
    doc = json.loads(to_sarif(lint(TEXT)))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    for res in run["results"]:
        assert rule_ids[res["ruleIndex"]] == res["ruleId"]
        assert res["level"] in ("error", "warning", "note")
        loc = res["locations"][0]["physicalLocation"]
        assert not loc["artifactLocation"]["uri"].startswith("/")
        assert loc["region"]["startLine"] >= 1


def test_html_is_self_contained_and_escaped(lint):
    html = to_html(lint(TEXT))
    assert "/*__DATA__*/" not in html
    assert not re.search(r"""(src|href)\s*=\s*["']?(https?:)?//""", html)
    assert "@import" not in html and "fonts.googleapis" not in html
    lt, gt = chr(92) + "u003c", chr(92) + "u003e"
    assert "</script><b>" not in html and f"{lt}/script{gt}{lt}b{gt}" in html
    assert "prefers-color-scheme: dark" in html and 'data-theme="dark"' in html
    assert chr(0x2014) not in html
