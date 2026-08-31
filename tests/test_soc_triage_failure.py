import pytest

from analyzer import soc_agent
from defensestack.database import get_alert, init_db, push_alert_to_db


@pytest.mark.asyncio
async def test_triage_failure_keeps_alert_pending_and_records_error(tmp_path, monkeypatch):
    import defensestack.database as db

    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "defensestack.db")
    init_db()

    push_alert_to_db(
        alert_id="alert-fail-1",
        ip="198.51.100.77",
        source="pytest",
        alert_type="test",
        raw_log="raw",
    )

    async def _boom(*_args, **_kwargs):
        raise RuntimeError("triage exploded")

    monkeypatch.setattr(soc_agent, "triage_alert", _boom)

    with pytest.raises(RuntimeError, match="triage exploded"):
        await soc_agent.triage_alert_by_id("alert-fail-1")

    row = get_alert("alert-fail-1")
    assert row is not None
    assert int(row["processed"]) == 0
    assert int(row["failure_count"]) == 1
    assert row["last_error"] == "triage exploded"
    assert row["ts_processed"] is None
