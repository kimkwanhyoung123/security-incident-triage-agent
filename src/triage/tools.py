"""The agent's read-only investigation tools.

Each tool returns a compact JSON string so the model sees deterministic,
parseable output. Tools close over a LogStore instance; enrichment tools use the
static mock sources. Nothing here can modify state — this is the read-only tool
surface the guardrails promise.
"""
from __future__ import annotations

import json
from typing import Optional

from langchain_core.tools import BaseTool, tool

from . import enrichment
from .log_store import LogStore


def build_tools(store: LogStore) -> list[BaseTool]:
    @tool
    def search_logs(
        user: Optional[str] = None,
        host: Optional[str] = None,
        src_ip: Optional[str] = None,
        action: Optional[str] = None,
        source: Optional[str] = None,
        contains: Optional[str] = None,
        start: Optional[str] = None,
        end: Optional[str] = None,
        limit: int = 30,
    ) -> str:
        """Search security logs. Provide any combination of filters (all ANDed):
        user, host, src_ip, action, source (auth|app|network|endpoint),
        contains (substring of the event detail), start/end (ISO-8601 UTC
        bounds). Returns up to `limit` matching events (max 50) as JSON."""
        limit = max(1, min(int(limit), 50))
        rows = store.search(
            user=user, host=host, src_ip=src_ip, action=action, source=source,
            contains=contains, start=start, end=end, limit=limit,
        )
        return json.dumps({"count": len(rows), "events": rows}, ensure_ascii=False)

    @tool
    def get_timeline(entity_type: str, entity_value: str) -> str:
        """Return the chronological activity for one entity. entity_type must be
        'user', 'host', or 'ip'; entity_value is the name/address. Use this to
        reconstruct what a user, host, or IP did over time."""
        try:
            rows = store.timeline(entity_type, entity_value)
        except ValueError as exc:
            return json.dumps({"error": str(exc)})
        return json.dumps({"count": len(rows), "events": rows}, ensure_ascii=False)

    @tool
    def lookup_ip(ip: str) -> str:
        """Look up threat-intelligence reputation for an IP address
        (clean | suspicious | malicious) with a short note."""
        return json.dumps(enrichment.lookup_ip(ip), ensure_ascii=False)

    @tool
    def get_asset(host: str) -> str:
        """Look up an asset's business criticality, role, and owner from the
        inventory. Use this to judge the impact/severity of activity on a host."""
        return json.dumps(enrichment.lookup_asset(host), ensure_ascii=False)

    @tool
    def get_user(user: str) -> str:
        """Look up an identity's department, role, and whether the account is
        privileged."""
        return json.dumps(enrichment.lookup_user(user), ensure_ascii=False)

    return [search_logs, get_timeline, lookup_ip, get_asset, get_user]
