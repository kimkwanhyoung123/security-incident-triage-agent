from triage.config import config
from triage.log_store import LogStore


def _store() -> LogStore:
    return LogStore(config.logs_path)


def test_loads_events():
    store = _store()
    assert len(store) > 100


def test_internal_fields_are_stripped():
    """The ground-truth `_scenario` tag must never leak to the agent."""
    store = _store()
    for evt in store.search(limit=50):
        assert not any(k.startswith("_") for k in evt), evt
    for evt in store.timeline("host", "db-01"):
        assert "_scenario" not in evt


def test_search_filters_are_anded():
    store = _store()
    rows = store.search(user="bob", action="login_failure", limit=50)
    assert rows, "expected brute-force failures for bob"
    assert all(r["user"] == "bob" and r["action"] == "login_failure" for r in rows)


def test_search_respects_limit():
    store = _store()
    assert len(store.search(limit=5)) <= 5


def test_timeline_orders_and_validates_entity():
    store = _store()
    tl = store.timeline("host", "db-01")
    assert tl == sorted(tl, key=lambda e: e["ts"])
    try:
        store.timeline("bogus", "x")
        assert False, "expected ValueError for bad entity_type"
    except ValueError:
        pass


def test_search_time_bounds():
    store = _store()
    rows = store.search(start="2026-07-20T09:00:00Z", end="2026-07-20T13:00:00Z", limit=50)
    assert all("2026-07-20T09:00:00Z" <= r["ts"] <= "2026-07-20T13:00:00Z" for r in rows)
