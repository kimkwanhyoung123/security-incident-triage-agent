"""Runtime configuration, loaded from environment (.env)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = PROJECT_ROOT / "data"
RUNS_DIR = PROJECT_ROOT / "runs"


@dataclass(frozen=True)
class Config:
    ollama_model: str = os.getenv("OLLAMA_MODEL", "llama3.2:3b")
    ollama_base_url: str = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
    max_iterations: int = int(os.getenv("MAX_ITERATIONS", "8"))
    temperature: float = float(os.getenv("TEMPERATURE", "0"))

    logs_path: Path = DATA_DIR / "logs.jsonl"
    scenarios_path: Path = DATA_DIR / "scenarios.json"
    runs_dir: Path = RUNS_DIR


config = Config()
