"""Portable entry point; all dependencies remain project-local."""
import sys
from pathlib import Path

root = Path(__file__).resolve().parent
sys.path[:0] = [str(root), str(root / ".deps")]
from skill_scanner.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
