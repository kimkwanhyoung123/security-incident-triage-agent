"""Read-only data-access layer over the JSONL log store.

This is deliberately the *only* place that touches the raw events. It strips
internal fields (anything prefixed with ``_``, e.g. the ground-truth
``_scenario`` tag) before returning rows, so neither the agent nor the tools
can ever see the labels used for evaluation.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable, Optional

INTERNAL_PREFIX = "_"


def _public(evt: dict) -> dict:
    """Drop internal-only fields before an event leaves the store."""
    return {k: v for k, v in evt.items() if not k.startswith(INTERNAL_PREFIX)}


class LogStore:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._events: list[dict] = self._load()

    def _load(self) -> list[dict]:
        rows: list[dict] = []
        with self.path.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
        rows.sort(key=lambda e: e["ts"])
        return rows

    def __len__(self) -> int:
        return len(self._events)

    def search(
        self,
        *,
        user: Optional[str] = None,
        host: Optional[str] = None,
        src_ip: Optional[str] = None,
        action: Optional[str] = None,
        source: Optional[str] = None,
        contains: Optional[str] = None,
        start: Optional[str] = None,
        end: Optional[str] = None,
        limit: int = 50,
    ) -> list[dict]:
        """Filter events by any combination of fields. All filters are ANDed."""
        out: list[dict] = []
        for evt in self._events:
            if user is not None and evt.get("user") != user:
                continue
            if host is not None and evt.get("host") != host:
                continue
            if src_ip is not None and evt.get("src_ip") != src_ip:
                continue
            if action is not None and evt.get("action") != action:
                continue
            if source is not None and evt.get("source") != source:
                continue
            if contains is not None and contains.lower() not in evt.get("detail", "").lower():
                continue
            if start is not None and evt["ts"] < start:
                continue
            if end is not None and evt["ts"] > end:
                continue
            out.append(_public(evt))
            if len(out) >= limit:
                break
        return out

    def timeline(self, entity_type: str, entity_value: str, limit: int = 60) -> list[dict]:
        """Chronological activity for one user / host / ip."""
        field = {"user": "user", "host": "host", "ip": "src_ip"}.get(entity_type)
        if field is None:
            raise ValueError(f"entity_type must be user|host|ip, got {entity_type!r}")
        rows = [_public(e) for e in self._events if e.get(field) == entity_value]
        return rows[:limit]

    def all(self) -> Iterable[dict]:
        return (_public(e) for e in self._events)

    # -- evaluation-only access (bypasses the public filter on purpose) --------
    def raw_events(self) -> list[dict]:
        """Full rows *including* internal fields. For the eval harness only."""
        return list(self._events)
