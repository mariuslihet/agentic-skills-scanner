import sys
from pathlib import Path

root = Path(__file__).resolve().parent
(root / ".test-runs").mkdir(exist_ok=True)
sys.path[:0] = [str(root), str(root / ".deps")]
import pytest
raise SystemExit(pytest.main([str(root / "tests"), *sys.argv[1:]]))
