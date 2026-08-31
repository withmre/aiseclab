"""Guard the Cycle-2 data enrichment.

Every block added in this cycle surfaces a field the backend already computed
and the page already fetched, so the risk is not that it breaks but that a
future refactor silently drops it and no one notices the hole reopen. These
assertions are on the rendered page (rename-proof), not on source strings.

The pages render against a freshly wiped `.pytest-data` database, so the
JS-populated blocks only carry their placeholders here; what is asserted is
that the container, its element id, and the consuming fetch are present, which
is exactly what a refactor would remove.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import defensestack.app as app_module


@pytest.fixture()
def client():
    original = app_module.is_authenticated
    app_module.is_authenticated = lambda request: True
    try:
        yield TestClient(app_module.app, base_url="https://testserver")
    finally:
        app_module.is_authenticated = original


def _html(client: TestClient, route: str) -> str:
    response = client.get(route)
    assert response.status_code == 200, f"{route} -> {response.status_code}"
    return response.text


def test_monitoring_surfaces_ram_disk_and_pipeline_integrity(client):
    html = _html(client, "/monitoring")
    # RAM and Disk tiles: the template had no `disk` or `ram` string at all.
    for token in ('id="sum-ram"', 'id="sum-disk"', 'id="sum-ram-hint"'):
        assert token in html, token
    # Pipeline-integrity counters: a non-zero drop count is the most
    # operationally important number on the page and was invisible.
    for token in ('id="sum-queue-overflow"', 'id="sum-log-drops"', 'id="sum-retry-buffer"'):
        assert token in html, token
    assert "Pipeline integrity" in html
    assert "Health checks" in html


def test_soc_surfaces_confusion_matrix_and_mttt_stages(client):
    html = _html(client, "/soc")
    assert 'id="pbq2-cmatrix"' in html
    assert 'id="pbq2-mttt-stages"' in html
    # Both blocks must read the KPI payload loadPBQ2 already fetched, not a new
    # request: renderPBQ2Detail is called from inside loadPBQ2.
    assert "renderPBQ2Detail" in html
    assert "/api/soc/kpis" in html


def test_cti_attacker_sheet_consumes_the_ai_explain_endpoint(client):
    # /api/ai/explain had zero frontend consumers; the attacker sheet is its
    # first. Render against a synthetic IP with no data: the card and its fetch
    # must still be present (the fetch degrades to a status line at runtime).
    html = _html(client, "/cti/attacker/203.0.113.7")
    assert 'id="ai-explain-card"' in html
    assert 'id="explain-contributions"' in html
    assert 'id="explain-heuristics"' in html
    assert "/api/ai/explain/" in html


def test_rd_correlations_table_has_a_geo_column(client):
    html = _html(client, "/rd")
    assert ">Geo<" in html
    # The geo fields are joined by list_correlations specifically, then were
    # dropped by the renderer; the cell reads them back.
    assert "r.country" in html
    assert "r.asn" in html


def test_detection_surfaces_recon_patterns_and_by_source(client):
    html = _html(client, "/detection")
    assert 'id="analyze-recon"' in html
    assert 'id="analyze-by-source"' in html
    assert "top_recon_patterns" in html
    assert "by_source" in html
