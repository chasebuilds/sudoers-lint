"""Output formats: text, JSON, SARIF 2.1.0 and a self-contained HTML report."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from importlib import resources

from . import __version__
from .catalog import RULES, SEVERITIES, SEVERITY_RANK
from .checks import Finding
from .expand import Expanded
from .loader import Policy

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "7.5", "medium": "5.0", "low": "3.0", "info": "1.0"}


@dataclass
class Result:
    policy: Policy
    expanded: Expanded
    findings: list[Finding]

    def counts(self) -> dict[str, int]:
        c = Counter(f.severity for f in self.findings)
        return {s: c.get(s, 0) for s in SEVERITIES}


def to_text(res: Result) -> str:
    lines = []
    for f in res.findings:
        lines.append(f"{f.loc}: {f.severity} {f.rule_id} {f.name}: {f.message}")
        for loc, msg in f.related:
            lines.append(f"    {msg}: {loc}")
    counts = res.counts()
    summary = ", ".join(f"{n} {s}" for s, n in counts.items() if n) or "no findings"
    lines.append(f"{len(res.policy.files)} file(s), {len(res.expanded.rules)} effective rule(s), {summary}")
    return "\n".join(lines)


def to_dict(res: Result) -> dict:
    return {
        "tool": {"name": "sudoers-lint", "version": __version__},
        "summary": {"files": len(res.policy.files), "rules": len(res.expanded.rules), "findings": len(res.findings),
                    "by_severity": res.counts()},
        "files": [{"path": f.logical, "included_from": f.parent, "via": f.via, "entries": f.entries}
                  for f in res.policy.files],
        "findings": [f.to_dict() for f in res.findings],
        "rules": [r.to_dict() for r in res.expanded.rules],
    }


def to_json(res: Result) -> str:
    return json.dumps(to_dict(res), indent=2)


def _uri(path: str) -> str:
    return path.lstrip("/") if path.startswith("/") else path


def to_sarif(res: Result) -> str:
    used = sorted({f.rule_id for f in res.findings})
    index = {rid: i for i, rid in enumerate(r.id for r in RULES)}
    rules = []
    for r in RULES:
        rules.append({
            "id": r.id,
            "name": r.name,
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.explanation},
            "help": {"text": f"{r.explanation} Fix: {r.fix}"},
            "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
            "properties": {"security-severity": SECURITY_SEVERITY[r.severity], "tags": ["security", "sudo"]},
        })
    results = []
    for f in res.findings:
        phys: dict = {"artifactLocation": {"uri": _uri(f.loc.file)}}
        if f.loc.line:
            phys["region"] = {"startLine": f.loc.line, "startColumn": max(1, f.loc.col)}
        result = {
            "ruleId": f.rule_id,
            "ruleIndex": index[f.rule_id],
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": f.message},
            "locations": [{"physicalLocation": phys}],
            "properties": {"severity": f.severity},
        }
        if f.related:
            result["relatedLocations"] = [
                {"id": i, "message": {"text": msg},
                 "physicalLocation": {"artifactLocation": {"uri": _uri(loc.file)},
                                      **({"region": {"startLine": loc.line, "startColumn": max(1, loc.col)}} if loc.line else {})}}
                for i, (loc, msg) in enumerate(f.related)]
        results.append(result)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "sudoers-lint", "version": __version__, "rules": rules}},
            "results": results,
            "properties": {"rulesTriggered": used},
        }],
    }
    return json.dumps(doc, indent=2)


def to_html(res: Result, title: str = "sudoers-lint report") -> str:
    template = resources.files("sudoers_lint").joinpath("templates/report.html").read_text(encoding="utf-8")
    data = to_dict(res)
    data["catalog"] = [{"id": r.id, "name": r.name, "severity": r.severity, "title": r.title,
                        "explanation": r.explanation, "fix": r.fix} for r in RULES]
    data["title"] = title
    data["problems"] = [{"kind": p.kind, "message": p.message, "loc": str(p.loc), "severity": p.severity}
                        for p in res.policy.problems]
    payload = json.dumps(data).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return template.replace("/*__DATA__*/null", payload)


def rules_catalog_text() -> str:
    lines = []
    for r in sorted(RULES, key=lambda r: r.id):
        lines.append(f"{r.id} {r.name} [{r.severity}] {r.title}")
        lines.append(f"    {r.explanation}")
        lines.append(f"    Fix: {r.fix}")
    return "\n".join(lines)


def worst(findings: list[Finding]) -> str | None:
    return min((f.severity for f in findings), key=lambda s: SEVERITY_RANK[s], default=None)


__all__ = ["Result", "rules_catalog_text", "to_html", "to_json", "to_sarif", "to_text", "worst"]
