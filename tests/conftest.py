import sys
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / ".deps")]


@pytest.fixture(scope="session")
def installed():
    root = Path("C:/Users/drago/.codex/skills")
    if not (root / "terminal-ops/SKILL.md").is_file():
        pytest.skip("Real installed skill corpus unavailable")
    return root
