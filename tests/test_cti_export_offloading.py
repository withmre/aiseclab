"""The three CTI export routes must not block the event loop or burn API quota.

Backlog item 10. A `to_thread` pass had already run over `app.py` (83 call
sites) and wrapped every neighbouring CTI route, but skipped exactly the three
export handlers, so each of them re-parsed every source log on the single
uvicorn worker's event loop.

`export_csv_enriched` was worse than slow: it called `get_attacker_profile` per
IP, and that calls `enrich_ip_external(want_abuseipdb=True)` behind one global
lock. On a 133-IP window that is 133 serialised paid-API calls against a
1000/day ceiling, for a bulk export that nobody reads per-IP.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = REPO_ROOT / "defensestack" / "app.py"
CTI = REPO_ROOT / "defensestack" / "cti_engine.py"

EXPORT_ROUTES = {
    "api_cti_export_stix": "export_stix_ip_profile",
    "api_cti_export_misp": "export_misp_event",
    "api_cti_export_csv": "export_csv_enriched",
}


@pytest.fixture(scope="module")
def app_tree() -> ast.Module:
    return ast.parse(APP.read_text(encoding="utf-8"))


def _function(tree: ast.Module, name: str) -> ast.AsyncFunctionDef:
    for node in ast.walk(tree):
        if isinstance(node, ast.AsyncFunctionDef) and node.name == name:
            return node
    raise AssertionError(f"{name} not found in app.py")


class TestExportsRunOffTheEventLoop:
    @pytest.mark.parametrize(("route", "helper"), sorted(EXPORT_ROUTES.items()))
    def test_the_blocking_helper_is_dispatched_to_a_thread(self, app_tree, route, helper):
        """Asserted on the AST, not on the source text.

        A substring check would pass on a comment mentioning to_thread. This
        requires the helper to be the first argument of an actual
        `asyncio.to_thread(...)` call inside the route.
        """
        fn = _function(app_tree, route)
        offloaded = {
            node.args[0].id
            for node in ast.walk(fn)
            if (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "to_thread"
                and node.args
                and isinstance(node.args[0], ast.Name))
        }
        assert helper in offloaded, (
            f"{route} calls {helper} directly on the event loop. "
            "Wrap it in asyncio.to_thread."
        )

    @pytest.mark.parametrize(("route", "helper"), sorted(EXPORT_ROUTES.items()))
    def test_the_helper_is_never_also_called_bare(self, app_tree, route, helper):
        """Guards the half-migration: wrapping one call and leaving another."""
        fn = _function(app_tree, route)
        for node in ast.walk(fn):
            if (isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == helper):
                raise AssertionError(
                    f"{route} still calls {helper}() directly as well as via to_thread"
                )


class TestBulkExportDoesNotBurnPaidQuota:
    def test_csv_export_uses_the_batched_profile_builder(self):
        """One pass over the logs, not one per IP."""
        source = CTI.read_text(encoding="utf-8")
        fn = next(n for n in ast.walk(ast.parse(source))
                  if isinstance(n, ast.FunctionDef) and n.name == "export_csv_enriched")
        called = {
            node.func.id
            for node in ast.walk(fn)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        assert "_build_profile_from_data" in called
        assert "get_attacker_profile" not in called, (
            "export_csv_enriched calls get_attacker_profile per IP again, which "
            "re-parses every log and calls AbuseIPDB for each address."
        )

    def test_the_bulk_export_never_calls_the_paid_enricher_itself(self):
        source = CTI.read_text(encoding="utf-8")
        fn = next(n for n in ast.walk(ast.parse(source))
                  if isinstance(n, ast.FunctionDef) and n.name == "export_csv_enriched")
        called = {
            node.func.id
            for node in ast.walk(fn)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        assert "enrich_ip_external" not in called
