"""Interface language for the SIEM front end.

The whole project ships in English: templates, JavaScript strings, API messages
and operator documentation. Templates still route every human-visible string
through ``t('English text')`` so the seam stays visible in the markup and a
future catalogue could be dropped in without touching 15 templates, but there is
no catalogue today and ``t`` is the identity function.

An earlier cycle served a French catalogue based on ``Accept-Language``. It was
removed on purpose: a single canonical language keeps the screenshots, the paper
and the open-source release consistent.
"""
from __future__ import annotations

DEFAULT_LOCALE = "en"
SUPPORTED_LOCALES = ("en",)


def t(key: str) -> str:
    """Return the interface string for ``key`` (English is the source text)."""
    return key


def i18n_context_processor(request) -> dict:
    """Inject ``locale`` and the ``t`` helper into every template render."""
    return {"locale": DEFAULT_LOCALE, "t": t}
