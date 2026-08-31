"""Tests for the interface language layer (defensestack/i18n.py).

The interface is English-only: ``t`` is the identity function and every page
declares ``lang="en"`` regardless of what the browser asks for. These tests pin
that contract, because the templates still carry ~750 ``t('...')`` call sites
and a regression there would blank them rather than fail loudly.
"""
from types import SimpleNamespace

from fastapi.testclient import TestClient

from defensestack.app import app
from defensestack.i18n import DEFAULT_LOCALE, SUPPORTED_LOCALES, i18n_context_processor, t

client = TestClient(app, base_url="https://testserver")


def test_english_is_the_only_supported_language():
    assert DEFAULT_LOCALE == "en"
    assert SUPPORTED_LOCALES == ("en",)


def test_t_is_the_identity_function():
    assert t("Sign in") == "Sign in"
    assert t("Dashboard") == "Dashboard"
    # Including for strings that never existed in any catalogue.
    assert t("__no_such_key__") == "__no_such_key__"


def test_context_processor_binds_locale_and_helper():
    ctx = i18n_context_processor(SimpleNamespace(state=SimpleNamespace()))
    assert ctx["locale"] == "en"
    assert ctx["t"]("Dashboard") == "Dashboard"


def test_login_page_renders_english():
    response = client.get("/login")
    assert response.status_code == 200
    assert "Sign in" in response.text
    assert 'lang="en"' in response.text


def test_french_browser_still_gets_english():
    """Accept-Language no longer changes anything: one canonical language."""
    response = client.get("/login", headers={"Accept-Language": "fr-FR,fr;q=0.9"})
    assert response.status_code == 200
    assert "Sign in" in response.text
    assert 'lang="en"' in response.text
    assert "Connexion" not in response.text
