"""Command line: check, explain, rules, corpus, eval."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .api import analyze
from .catalog import SEVERITIES, SEVERITY_RANK
from .explain import explain, render_text
from .inputs import ManifestError, load_groups
from .report import rules_catalog_text, to_html, to_json, to_sarif, to_text


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--root", type=Path, help="treat this directory as / when resolving absolute include paths")
    p.add_argument("--hostname", help="value for %%h in include paths")
    p.add_argument("--manifest", type=Path, help="TOML or JSON list of paths with owner, group and mode")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="sudoers-lint", description="Offline sudoers auditor.")
    ap.add_argument("--version", action="version", version=f"sudoers-lint {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("check", help="lint sudoers files and sudoers.d directories")
    c.add_argument("paths", nargs="+", type=Path)
    _common(c)
    c.add_argument("--format", choices=["text", "json", "sarif", "html"], default="text")
    c.add_argument("-o", "--output", type=Path, help="write the report here instead of stdout")
    c.add_argument("--fail-on", choices=[*SEVERITIES, "never"], default="high",
                   help="exit 1 when a finding is at or above this severity (default: high)")
    c.add_argument("--min-severity", choices=SEVERITIES, default="info", help="hide findings below this severity")
    c.add_argument("--fragment", action="store_true",
                   help="inputs are drop-in fragments: skip checks for Defaults that belong in the main file")

    e = sub.add_parser("explain", help="what can this user run?")
    e.add_argument("user")
    e.add_argument("-f", "--file", dest="files", action="append", type=Path, required=True,
                   help="sudoers file or directory (repeatable)")
    e.add_argument("--host", help="only rules that apply on this host")
    e.add_argument("--groups", type=Path, help="group membership: /etc/group format or JSON {group: [users]}")
    e.add_argument("--json", action="store_true")
    _common(e)

    sub.add_parser("rules", help="list the findings catalog")

    g = sub.add_parser("corpus", help="write a synthetic labelled corpus")
    g.add_argument("out", type=Path)
    g.add_argument("--files", type=int, default=60)
    g.add_argument("--seed", type=int, default=7)

    v = sub.add_parser("eval", help="generate a synthetic corpus and score precision/recall per finding")
    v.add_argument("--files", type=int, default=60)
    v.add_argument("--seed", type=int, action="append", help="repeatable; default 1 2 3")
    v.add_argument("--json", type=Path, help="also write the scores as JSON")
    v.add_argument("--markdown", action="store_true", help="print a Markdown table")
    return ap


def _emit(text: str, output: Path | None) -> None:
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text + ("" if text.endswith("\n") else "\n"), encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text + "\n")


def cmd_check(args) -> int:
    missing = [p for p in args.paths if not p.exists()]
    if missing:
        print(f"sudoers-lint: no such file or directory: {', '.join(map(str, missing))}", file=sys.stderr)
        return 2
    try:
        res = analyze(args.paths, root=args.root, manifest=args.manifest, hostname=args.hostname, fragment=args.fragment)
    except (ManifestError, OSError) as e:
        print(f"sudoers-lint: {e}", file=sys.stderr)
        return 2
    limit = SEVERITY_RANK[args.min_severity]
    res.findings = [f for f in res.findings if SEVERITY_RANK[f.severity] <= limit]
    render = {"text": to_text, "json": to_json, "sarif": to_sarif, "html": to_html}[args.format]
    _emit(render(res), args.output)
    if args.fail_on == "never":
        return 0
    bar = SEVERITY_RANK[args.fail_on]
    return 1 if any(SEVERITY_RANK[f.severity] <= bar for f in res.findings) else 0


def cmd_explain(args) -> int:
    try:
        res = analyze(args.files, root=args.root, manifest=None, hostname=args.hostname)
        groups = load_groups(args.groups) if args.groups else {}
    except (OSError, ValueError) as e:
        print(f"sudoers-lint: {e}", file=sys.stderr)
        return 2
    exp = explain(res.expanded, args.user, groups, args.host)
    print(json.dumps(exp.to_dict(), indent=2) if args.json else render_text(exp))
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "check":
        return cmd_check(args)
    if args.cmd == "explain":
        return cmd_explain(args)
    if args.cmd == "rules":
        print(rules_catalog_text())
        return 0
    if args.cmd == "corpus":
        from .corpus import write_corpus
        n = write_corpus(args.out, args.files, args.seed)
        print(f"wrote {n} files and labels.json to {args.out}")
        return 0
    if args.cmd == "eval":
        from .evaluate import format_markdown, format_text, run_eval
        scores = run_eval(args.files, args.seed or [1, 2, 3])
        print(format_markdown(scores) if args.markdown else format_text(scores))
        if args.json:
            _emit(json.dumps(scores, indent=2), args.json)
        return 0
    return 2
