"""Score the checks against the synthetic corpus: precision and recall per finding id."""

from __future__ import annotations

import json
import tempfile
from collections import defaultdict
from pathlib import Path

from .api import analyze
from .catalog import BY_ID
from .corpus import write_corpus


def score_corpus(corpus: Path) -> dict[str, dict[str, int]]:
    labels = json.loads((corpus / "labels.json").read_text(encoding="utf-8"))["files"]
    counts: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    manifest = corpus / "manifest.toml"
    for name, expected in labels.items():
        res = analyze([corpus / name], root=corpus, manifest=manifest)
        found = {(f.loc.line, f.rule_id) for f in res.findings}
        want = {(line, rule) for line, rule in expected}
        for _, rule in found & want:
            counts[rule]["tp"] += 1
        for _, rule in found - want:
            counts[rule]["fp"] += 1
        for _, rule in want - found:
            counts[rule]["fn"] += 1
    return counts


def run_eval(files: int = 60, seeds: list[int] | None = None) -> dict:
    total: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    seeds = seeds or [1, 2, 3]
    for seed in seeds:
        with tempfile.TemporaryDirectory(prefix="sudoers-lint-eval-") as tmp:
            corpus = Path(tmp)
            write_corpus(corpus, files, seed)
            for rule, c in score_corpus(corpus).items():
                for k, v in c.items():
                    total[rule][k] += v
    rows = []
    for rule in sorted(total):
        c = total[rule]
        tp, fp, fn = c["tp"], c["fp"], c["fn"]
        rows.append({
            "rule": rule, "name": BY_ID[rule].name, "planted": tp + fn, "tp": tp, "fp": fp, "fn": fn,
            "precision": round(tp / (tp + fp), 3) if tp + fp else None,
            "recall": round(tp / (tp + fn), 3) if tp + fn else None,
        })
    tp = sum(r["tp"] for r in rows)
    fp = sum(r["fp"] for r in rows)
    fn = sum(r["fn"] for r in rows)
    overall = {"tp": tp, "fp": fp, "fn": fn,
               "precision": round(tp / (tp + fp), 3) if tp + fp else None,
               "recall": round(tp / (tp + fn), 3) if tp + fn else None}
    return {"files_per_seed": files, "seeds": seeds, "rows": rows, "overall": overall}


def _fmt(x) -> str:
    return "n/a" if x is None else f"{x:.3f}"


def format_text(scores: dict) -> str:
    lines = [f"{'rule':6} {'name':24} {'planted':>7} {'tp':>5} {'fp':>5} {'fn':>5} {'prec':>6} {'recall':>6}"]
    for r in scores["rows"]:
        lines.append(f"{r['rule']:6} {r['name']:24} {r['planted']:>7} {r['tp']:>5} {r['fp']:>5} {r['fn']:>5} "
                     f"{_fmt(r['precision']):>6} {_fmt(r['recall']):>6}")
    o = scores["overall"]
    lines.append(f"overall: tp {o['tp']} fp {o['fp']} fn {o['fn']} precision {_fmt(o['precision'])} recall {_fmt(o['recall'])}"
                 f" ({scores['files_per_seed']} files x seeds {scores['seeds']})")
    return "\n".join(lines)


def format_markdown(scores: dict) -> str:
    lines = ["| Rule | Name | Planted | TP | FP | FN | Precision | Recall |", "|---|---|---:|---:|---:|---:|---:|---:|"]
    for r in scores["rows"]:
        lines.append(f"| {r['rule']} | {r['name']} | {r['planted']} | {r['tp']} | {r['fp']} | {r['fn']} | "
                     f"{_fmt(r['precision'])} | {_fmt(r['recall'])} |")
    o = scores["overall"]
    lines.append(f"| **All** | | {o['tp'] + o['fn']} | {o['tp']} | {o['fp']} | {o['fn']} | {_fmt(o['precision'])} | {_fmt(o['recall'])} |")
    return "\n".join(lines)
