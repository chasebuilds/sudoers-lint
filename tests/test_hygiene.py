from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP = {".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache", "build", "dist", "out"}


def test_no_em_dashes_anywhere():
    bad = []
    for path in ROOT.rglob("*"):
        if any(part in SKIP or part.endswith(".egg-info") for part in path.relative_to(ROOT).parts):
            continue
        if path.is_file() and path.suffix not in {".png"} and chr(0x2014) in path.read_text(encoding="utf-8", errors="ignore"):
            bad.append(str(path))
    assert bad == []
