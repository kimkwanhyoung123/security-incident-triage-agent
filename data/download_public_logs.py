"""Download the public log samples used for evaluation.

Source: LogHub (https://github.com/logpai/loghub), the standard public collection
of log datasets for log-analysis research. We fetch the 2k-line samples, which
are small and fast to run against.

The raw files are NOT committed to this repository — run this script to fetch
them locally. Run:  python data/download_public_logs.py
"""
from __future__ import annotations

import sys
import urllib.request
from pathlib import Path

RAW_DIR = Path(__file__).resolve().parent / "public" / "raw"
BASE = "https://raw.githubusercontent.com/logpai/loghub/master"

FILES = {
    "openssh": f"{BASE}/OpenSSH/OpenSSH_2k.log",
    "linux": f"{BASE}/Linux/Linux_2k.log",
    "apache": f"{BASE}/Apache/Apache_2k.log",
    "bgl": f"{BASE}/BGL/BGL_2k.log",
}


def main() -> int:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    for name, url in FILES.items():
        target = RAW_DIR / f"{name}.log"
        if target.exists():
            print(f"skip   {name} (already present)")
            continue
        try:
            with urllib.request.urlopen(url, timeout=60) as resp:
                target.write_bytes(resp.read())
            print(f"fetch  {name}  ({target.stat().st_size // 1024} KB)")
        except Exception as exc:  # network is the only realistic failure here
            print(f"FAILED {name}: {exc}", file=sys.stderr)
            return 1
    print(f"\nRaw logs in {RAW_DIR}")
    print("Next: python data/build_public_scenarios.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
