import json

from sudoers_lint.corpus import write_corpus
from sudoers_lint.evaluate import format_markdown, run_eval, score_corpus


def test_corpus_is_deterministic(tmp_path):
    write_corpus(tmp_path / "a", files=5, seed=3)
    write_corpus(tmp_path / "b", files=5, seed=3)
    for name in ("case_000.sudoers", "labels.json"):
        assert (tmp_path / "a" / name).read_text() == (tmp_path / "b" / name).read_text()


def test_corpus_parses_cleanly_except_planted_errors(tmp_path):
    write_corpus(tmp_path, files=20, seed=5)
    labels = json.loads((tmp_path / "labels.json").read_text())["files"]
    counts = score_corpus(tmp_path)
    planted = sum(1 for v in labels.values() for _, r in v if r == "SL016")
    assert counts["SL016"]["fp"] == 0 and counts["SL016"]["tp"] == planted


def test_eval_numbers(tmp_path):
    scores = run_eval(files=15, seeds=[11])
    assert scores["overall"]["precision"] > 0.9
    assert "| **All** |" in format_markdown(scores)
