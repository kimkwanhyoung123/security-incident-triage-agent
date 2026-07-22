"""Mock enrichment sources: threat intel, asset inventory, identity directory.

In a real deployment these would be API calls to a TIP, a CMDB, and an IdP.
Here they are static lookups so the project runs fully offline and
deterministically.
"""
from __future__ import annotations

# Known-bad indicators (RFC 5737 documentation IPs — never real hosts).
_IP_REPUTATION = {
    "203.0.113.45": {"reputation": "suspicious", "country": "N/A",
                     "notes": "Seen in credential-stuffing feeds."},
    "203.0.113.200": {"reputation": "malicious", "country": "N/A",
                      "notes": "Known C2 infrastructure."},
    "198.51.100.9": {"reputation": "suspicious", "country": "N/A",
                     "notes": "Bulletproof hosting; data-exfil sink."},
}

_ASSETS = {
    "web-01": {"criticality": "medium", "role": "public web frontend", "owner": "platform"},
    "web-02": {"criticality": "medium", "role": "public web frontend", "owner": "platform"},
    "app-01": {"criticality": "high", "role": "application / identity service", "owner": "platform"},
    "db-01": {"criticality": "critical", "role": "finance database", "owner": "data"},
    "vpn-gw": {"criticality": "high", "role": "remote-access gateway", "owner": "netsec"},
    "carol-laptop": {"criticality": "low", "role": "employee workstation", "owner": "carol"},
    "bob-laptop": {"criticality": "low", "role": "employee workstation", "owner": "bob"},
}

_USERS = {
    "alice": {"dept": "engineering", "role": "developer", "privileged": False},
    "bob": {"dept": "finance", "role": "analyst", "privileged": False},
    "carol": {"dept": "sales", "role": "account exec", "privileged": False},
    "dave": {"dept": "engineering", "role": "sre", "privileged": True},
    "erin": {"dept": "hr", "role": "generalist", "privileged": False},
    "frank": {"dept": "it", "role": "helpdesk", "privileged": False},
    "svc_backup": {"dept": "platform", "role": "service account", "privileged": True},
}


def lookup_ip(ip: str) -> dict:
    rep = _IP_REPUTATION.get(ip)
    if rep is None:
        return {"ip": ip, "reputation": "clean", "country": "internal/unknown",
                "notes": "No adverse intel."}
    return {"ip": ip, **rep}


def lookup_asset(host: str) -> dict:
    info = _ASSETS.get(host)
    if info is None:
        return {"host": host, "criticality": "unknown", "role": "unknown", "owner": "unknown"}
    return {"host": host, **info}


def lookup_user(user: str) -> dict:
    info = _USERS.get(user)
    if info is None:
        return {"user": user, "dept": "unknown", "role": "unknown", "privileged": False}
    return {"user": user, **info}
