"""Guard tests: sync sqlite I/O must never run on the uvicorn event loop.

The SIEM runs a single uvicorn worker, so any blocking call made directly from
a coroutine stalls every other request (the HTTP wedge of Cycle 5). These tests
pin the hot spots found so far:

  * Bug B — _tarpit_middleware, on the honeypot hot path (3 sqlite connections
    per unauthenticated request).
  * Bug C — _analyze_behavior_patterns, ~10 statements including a 6h scan of
    response_decisions (~1.5M rows), every 5 minutes.
  * Bug E — /api/soc/kpis, which called get_rag() inline. That constructs the
    whole RAG corpus on first use, so the first /soc visit after a restart
    froze the worker for 83 seconds and the page's other three fetches
    returned in the same millisecond having done nothing but wait. The measured
    build is 70-90s: a document count for a dashboard tile is never worth it,
    hence rag_stats_if_built, which reports rather than builds.

Same pattern as test_triage_runs_blocking_io_off_the_event_loop: spy on
asyncio.to_thread and assert the helper was dispatched to it.
"""
import asyncio
import threading
import time

import pytest
from fastapi.testclient import TestClient

import defensestack.app as ds
from analyzer import rag_agent
from defensestack import response_pipeline as rp


class _StopLoop(Exception):
    """Break out of a `while True:` background task after one iteration."""


@pytest.fixture
def spy_to_thread(monkeypatch):
    """Record the names of the callables dispatched via asyncio.to_thread."""
    dispatched: list[str] = []
    real_to_thread = asyncio.to_thread

    async def _spy(fn, *args, **kwargs):
        dispatched.append(getattr(fn, "__name__", None) or repr(fn))
        return await real_to_thread(fn, *args, **kwargs)

    monkeypatch.setattr(ds.asyncio, "to_thread", _spy)
    return dispatched


def test_tarpit_middleware_dispatches_delay_lookup_to_a_thread(monkeypatch, spy_to_thread):
    """Bug B: get_tarpit_delay_s opens 3 sqlite connections per request."""
    monkeypatch.setenv("TARPIT_DISABLED", "0")
    rp.invalidate_tarpit_delay_cache()

    def get_tarpit_delay_s_cached(_ip: str) -> float:
        return 0.0

    monkeypatch.setattr(ds, "get_tarpit_delay_s_cached", get_tarpit_delay_s_cached)

    with TestClient(ds.app, base_url="https://testserver") as client:
        assert client.get("/health").status_code == 200

    assert any("get_tarpit_delay_s_cached" in name for name in spy_to_thread), spy_to_thread


def test_tarpit_middleware_serves_cached_delay_without_a_thread(monkeypatch, spy_to_thread):
    """A warm cache entry is a plain dict lookup: no thread hop, no sqlite."""
    monkeypatch.setenv("TARPIT_DISABLED", "0")
    rp.invalidate_tarpit_delay_cache()
    monkeypatch.setattr(ds, "peek_tarpit_delay_s", lambda _ip: 0.0)

    def get_tarpit_delay_s_cached(_ip: str) -> float:  # pragma: no cover - must not run
        raise AssertionError("cache hit must not reach the sqlite path")

    monkeypatch.setattr(ds, "get_tarpit_delay_s_cached", get_tarpit_delay_s_cached)

    with TestClient(ds.app, base_url="https://testserver") as client:
        assert client.get("/health").status_code == 200

    assert not any("get_tarpit_delay_s_cached" in name for name in spy_to_thread)


def test_tarpit_delay_cache_memoizes_then_expires(monkeypatch):
    """One sqlite round-trip per IP per TTL window, and invalidation is honoured."""
    calls: list[str] = []

    def _fake_delay(ip: str) -> float:
        calls.append(ip)
        return 4.0

    monkeypatch.setattr(rp, "get_tarpit_delay_s", _fake_delay)
    rp.invalidate_tarpit_delay_cache()

    assert rp.get_tarpit_delay_s_cached("198.51.100.7") == 4.0
    assert rp.get_tarpit_delay_s_cached("198.51.100.7") == 4.0
    assert calls == ["198.51.100.7"]
    assert rp.peek_tarpit_delay_s("198.51.100.7") == 4.0

    rp.invalidate_tarpit_delay_cache("198.51.100.7")
    assert rp.peek_tarpit_delay_s("198.51.100.7") is None
    assert rp.get_tarpit_delay_s_cached("198.51.100.7") == 4.0
    assert calls == ["198.51.100.7", "198.51.100.7"]

    rp.invalidate_tarpit_delay_cache()


def test_whitelist_mutation_invalidates_the_tarpit_cache(monkeypatch):
    """A freshly whitelisted IP must stop being tarpitted immediately.

    Regression guard for the human-session tarpit bypass: a stale cached delay
    would keep delaying an operator for a whole TTL window.
    """
    monkeypatch.setattr(rp, "get_tarpit_delay_s", lambda _ip: 6.0)
    rp.invalidate_tarpit_delay_cache()
    assert rp.get_tarpit_delay_s_cached("198.51.100.8") == 6.0

    rp.add_whitelist("198.51.100.8", "pytest", "pytest")
    try:
        assert rp.peek_tarpit_delay_s("198.51.100.8") is None
    finally:
        rp.remove_whitelist("198.51.100.8")
        rp.invalidate_tarpit_delay_cache()


def test_behavior_analysis_runs_sqlite_and_file_io_off_the_event_loop(monkeypatch, spy_to_thread):
    """Bug C: the whole query block + report write must be threaded."""
    snapshot = {
        "traffic_stats": {
            "total_decisions": 12,
            "unique_ips": 3,
            "tagged_count": 2,
            "tarpit_count": 1,
            "block_count": 0,
            "avg_score": 21.5,
        },
        "rows": {
            "total": 4,
            "avg_duration": 12.5,
            "unique_ips": 2,
            "unique_paths": 3,
            "burst_count": 3,
            "total_recon_score": 20,
        },
        "verified_human_count": 200,
        # Above _BEHAVIOR_BASELINE_MIN_SAMPLES: the comparator now refuses to
        # divide by a denominator too small to have been observed, so a 4-request
        # baseline yields no findings at all and this test would pass its
        # threading assertions while silently losing its burst assertion.
        "baseline": {
            "total": 200,
            "avg_duration": 800.0,
            "unique_ips": 1,
            "unique_paths": 1,
            "burst_count": 0,
            "total_recon_score": 0,
        },
        "baseline_kind": "verified_human",
        "top_paths": [{"path": "/wp-login.php", "cnt": 3}],
        "hourly": [{"hour": "12:00", "cnt": 3}],
    }
    written: list[dict] = []

    def _collect_behavior_snapshot() -> dict:
        return snapshot

    def _write_behavior_report(report: dict) -> None:
        written.append(report)

    monkeypatch.setattr(ds, "_collect_behavior_snapshot", _collect_behavior_snapshot)
    monkeypatch.setattr(ds, "_write_behavior_report", _write_behavior_report)

    sleeps: list[float] = []

    async def _fake_sleep(delay):
        sleeps.append(delay)
        if len(sleeps) > 1:  # startup settle, then one full cycle
            raise _StopLoop

    monkeypatch.setattr(ds.asyncio, "sleep", _fake_sleep)

    with pytest.raises(_StopLoop):
        asyncio.run(ds._analyze_behavior_patterns())

    assert any("_collect_behavior_snapshot" in name for name in spy_to_thread), spy_to_thread
    assert any("_write_behavior_report" in name for name in spy_to_thread), spy_to_thread
    assert written and written[0]["traffic_volume"]["total_decisions"] == 12
    # The burst gap (75% vs 0%) must still surface as a finding.
    assert any(f["metric"] == "burst_rate" for f in written[0]["findings"])


def test_ssh_ingestion_counts_recent_hits_off_the_event_loop():
    """Bug D (same class): the per-line bruteforce lookup is a sync query."""
    import inspect

    source = inspect.getsource(ds._ingest_ssh_logs)
    assert "asyncio.to_thread(_recent_ssh_hits" in source
    assert "_get_connection()" not in source


# Bug E — the SOC page's 83-second freeze.


@pytest.fixture
def soc_client(monkeypatch):
    """Authenticated client with no lifespan: these assertions are about one
    request handler, not about the startup daemons."""
    monkeypatch.setattr(ds, "is_authenticated", lambda request: True)
    return TestClient(ds.app, base_url="https://testserver")


def test_soc_kpis_never_builds_the_rag_index(monkeypatch, soc_client):
    """The defect itself: a KPI request must not be able to construct a corpus.

    Offloading to a thread alone would not have fixed this. The page would
    still have hung for 83 seconds, just without taking the rest of the SIEM
    down with it.
    """
    builds: list[bool] = []

    def _explode(self, force: bool = False):
        builds.append(force)
        raise AssertionError("a KPI request must never build the RAG corpus")

    monkeypatch.setattr(rag_agent.RagAgent, "build", _explode)
    monkeypatch.setattr(rag_agent, "_INSTANCE", None)
    monkeypatch.setattr(rag_agent, "_READY", False)

    response = soc_client.get("/api/soc/kpis?window_hours=24")

    assert builds == [], "the endpoint reached get_rag()"
    assert response.status_code == 200
    assert response.json()["rag"]["ready"] is False


def test_soc_kpis_dispatches_both_reads_to_a_thread(soc_client, spy_to_thread):
    """The sqlite pass is cheap today (25ms at 24h) but grows with the window;
    336ms at 168h is already a visible stall on a single-worker loop."""
    assert soc_client.get("/api/soc/kpis?window_hours=24").status_code == 200

    assert any("soc_kpis_summary" in name for name in spy_to_thread), spy_to_thread
    assert any("rag_stats_if_built" in name for name in spy_to_thread), spy_to_thread


def test_soc_pbq1_dispatches_its_queries_to_a_thread(soc_client, spy_to_thread):
    assert soc_client.get("/api/soc/pbq1").status_code == 200

    assert any("_collect_pbq1" in name for name in spy_to_thread), spy_to_thread


def test_rag_stats_do_not_wait_for_an_in_flight_build(monkeypatch):
    """build() holds the instance lock for its whole run, so a stats reader
    that simply took the lock would inherit the full build latency."""
    instance = rag_agent.RagAgent()
    monkeypatch.setattr(rag_agent, "_INSTANCE", instance)
    monkeypatch.setattr(rag_agent, "_READY", True)
    assert rag_agent.rag_stats_if_built()["ready"] is True

    holding = threading.Event()
    release = threading.Event()

    def _hold_the_build_lock() -> None:
        with instance._lock:
            holding.set()
            release.wait(10)

    builder = threading.Thread(target=_hold_the_build_lock, daemon=True)
    builder.start()
    try:
        assert holding.wait(10), "the stand-in build never took the lock"
        started = time.perf_counter()
        stats = rag_agent.rag_stats_if_built()
        elapsed = time.perf_counter() - started
    finally:
        release.set()
        builder.join(10)

    assert stats["ready"] is False
    assert elapsed < 0.5, f"stats waited {elapsed:.2f}s on a build in progress"


def test_warm_rag_is_what_flips_stats_to_ready(monkeypatch):
    """The startup warm-up is what makes the index ready, so no request has
    to. Until it lands, `ready` is False and callers report absence."""
    built: list[bool] = []

    class _FakeAgent:
        def __init__(self) -> None:
            self._lock = threading.RLock()
            self._built_at = 1234.0

        def build(self, force: bool = False) -> None:
            built.append(force)

        def _stats_locked(self) -> dict:
            return {
                "documents": 7,
                "embeddings_enabled": True,
                "embedding_model": "fake",
                "built_at": self._built_at,
            }

        def stats(self) -> dict:
            with self._lock:
                return self._stats_locked()

    monkeypatch.setattr(rag_agent, "RagAgent", _FakeAgent)
    monkeypatch.setattr(rag_agent, "_INSTANCE", None)
    monkeypatch.setattr(rag_agent, "_READY", False)

    assert rag_agent.rag_stats_if_built() == dict(rag_agent._UNBUILT_STATS)

    rag_agent.warm_rag()

    assert built == [False]
    warmed = rag_agent.rag_stats_if_built()
    assert warmed["ready"] is True
    assert warmed["documents"] == 7
