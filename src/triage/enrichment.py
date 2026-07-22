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


def _is_private(ip: str) -> bool:
    if ip.startswith(("10.", "192.168.")):
        return True
    if ip.startswith("172."):
        try:
            return 16 <= int(ip.split(".")[1]) <= 31
        except (IndexError, ValueError):
            return False
    return False


def lookup_ip(ip: str) -> dict:
    """Reputation lookup.

    An address with no intel is reported as ``unknown``, never ``clean`` — on
    real-world logs most attacker IPs simply aren't in any feed, and calling
    them "clean" would push the agent toward a false negative.
    """
    rep = _IP_REPUTATION.get(ip)
    if rep is not None:
        return {"ip": ip, **rep}
    if _is_private(ip):
        return {"ip": ip, "reputation": "internal", "country": "internal",
                "notes": "Private (RFC 1918) address inside the environment."}
    return {"ip": ip, "reputation": "unknown", "country": "unknown",
            "notes": "External address with no threat-intel record. "
                     "Unknown is not the same as safe — judge it on behaviour."}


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
