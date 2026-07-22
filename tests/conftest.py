import sys
from pathlib import Path

# Make the `triage` package importable in tests without an install step.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
