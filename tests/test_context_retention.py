import pytest

from phantomnet.context.retention import (
    DEFAULT_TTL_SECONDS,
    ContextRetentionError,
    ContextRetentionStore,
)


class FakeClock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture
def store():
    clock = FakeClock()
    return ContextRetentionStore(clock=clock), clock


def test_default_ttl_is_ten_minutes():
    assert DEFAULT_TTL_SECONDS == 600.0


def test_add_and_retrieve_context(store):
    service, _ = store
    service.add("session-a", "decoy database hostname decoy-db-01")
    results = service.retrieve("session-a", "database hostname")
    assert results
    assert results[0]["content"] == "decoy database hostname decoy-db-01"


def test_context_expires_at_ttl_boundary(store):
    service, clock = store
    service.add("session-a", "synthetic system hostname decoy-web-01")
    clock.advance(599.999)
    assert service.retrieve("session-a", "system hostname")
    clock.advance(0.001)
    assert service.retrieve("session-a", "system hostname") == []


def test_expired_context_is_removed_by_cleanup(store):
    service, clock = store
    service.add("session-a", "fictional employee directory")
    clock.advance(600)
    assert service.cleanup() == 1
    assert service.retrieve("session-a", "employee directory") == []



@pytest.mark.parametrize("invalid_time", [float("nan"), float("inf"), float("-inf")])
def test_cleanup_rejects_non_finite_clock(store, invalid_time):
    service, clock = store
    service.add("session-a", "fictional employee directory")
    clock.now = invalid_time

    with pytest.raises(ContextRetentionError, match="finite timestamp"):
        service.cleanup()


def test_sessions_cannot_retrieve_each_others_context(store):
    service, _ = store
    service.add("session-a", "private decoy system alpha")
    service.add("session-b", "private decoy system beta")

    session_a_results = service.retrieve("session-a", "decoy system beta")
    session_b_results = service.retrieve("session-b", "decoy system beta")

    assert all("beta" not in item["content"] for item in session_a_results)
    assert session_a_results
    assert session_b_results
    assert session_b_results[0]["content"].endswith("beta")


def test_storage_is_bounded_by_max_entries():
    clock = FakeClock()
    service = ContextRetentionStore(max_entries=2, clock=clock)
    service.add("session-a", "oldest synthetic record")
    clock.advance(1)
    service.add("session-a", "middle synthetic record")
    clock.advance(1)
    service.add("session-a", "newest synthetic record")
    results = service.retrieve("session-a", "synthetic record", limit=5)
    assert len(results) == 2
    assert all("oldest" not in item["content"] for item in results)


@pytest.mark.parametrize("session_id", ["", "   ", "x" * 129, None])
def test_invalid_session_id_is_rejected(store, session_id):
    service, _ = store
    with pytest.raises(ContextRetentionError):
        service.add(session_id, "synthetic content")


@pytest.mark.parametrize("content", ["", "  ", None, "x" * 4097])
def test_invalid_context_content_is_rejected(store, content):
    service, _ = store
    with pytest.raises(ContextRetentionError):
        service.add("session-a", content)


@pytest.mark.parametrize("ttl", [0, -1, float("inf"), float("nan"), True])
def test_invalid_ttl_is_rejected(ttl):
    with pytest.raises(ContextRetentionError):
        ContextRetentionStore(ttl_seconds=ttl)


@pytest.mark.parametrize("limit", [0, -1, True, 1.5])
def test_invalid_retrieval_limit_is_rejected(store, limit):
    service, _ = store
    with pytest.raises(ContextRetentionError):
        service.retrieve("session-a", "synthetic context", limit=limit)


def test_retrieval_does_not_return_expired_context_when_other_records_exist(store):
    service, clock = store
    service.add("session-a", "expired decoy database")
    clock.advance(600)
    service.add("session-a", "current synthetic filesystem")
    results = service.retrieve("session-a", "database filesystem")
    assert len(results) == 1
    assert results[0]["content"] == "current synthetic filesystem"
