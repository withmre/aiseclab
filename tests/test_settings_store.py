"""Unit tests for the allowlisted .env settings store.

Every test points AISEC_ENV_FILE at a tmp file so the real .env is never
touched. The store must reject unknown keys, clamp numerics, validate enums,
mask secrets on read, preserve unmanaged lines and comments, and mirror the
Kimi/Moonshot alias.
"""

import importlib

import pytest


@pytest.fixture
def store(tmp_path, monkeypatch):
    envfile = tmp_path / "test.env"
    monkeypatch.setenv("AISEC_ENV_FILE", str(envfile))
    import defensestack.settings_store as s
    importlib.reload(s)  # not strictly needed (path read per-call), but explicit
    # Keep the process env clean so _effective() reflects the file, not inherited.
    for key in list(s._BY_KEY) + [s._KIMI_ALIAS]:
        monkeypatch.delenv(key, raising=False)
    return s, envfile


def test_read_masks_secret_never_leaks_value(store):
    s, envfile = store
    envfile.write_text("GROQ_API_KEY=gsk_supersecretvalue1234\n", encoding="utf-8")
    data = s.read_settings()
    fields = {f["key"]: f for sec in data["sections"] for f in sec["fields"]}
    groq = fields["GROQ_API_KEY"]
    assert groq["set"] is True
    assert "value" not in groq
    assert "supersecret" not in groq["hint"]
    assert groq["hint"].endswith("1234")  # masked hint keeps only the tail


def test_read_sections_grouped(store):
    s, _ = store
    data = s.read_settings()
    ids = [sec["id"] for sec in data["sections"]]
    assert ids == ["alerting", "providers", "detection", "cti"]


def test_write_unknown_key_rejected(store):
    s, envfile = store
    res = s.write_settings({"DS_ADMIN_HASH": "$2b$whatever", "totally_made_up": 1})
    rejected = {r["key"] for r in res["rejected"]}
    assert "DS_ADMIN_HASH" in rejected  # infra key not writable from UI
    assert "totally_made_up" in rejected
    # Nothing valid to apply, so the store never even creates the file.
    assert not envfile.exists()


def test_write_int_clamped(store):
    s, _ = store
    res = s.write_settings({"AISEC_BLOCK_THRESHOLD": 999})
    assert "AISEC_BLOCK_THRESHOLD" in res["applied"]
    assert s.read_settings()  # sanity
    fields = {f["key"]: f for sec in s.read_settings()["sections"] for f in sec["fields"]}
    assert fields["AISEC_BLOCK_THRESHOLD"]["value"] == "100"


def test_write_enum_validated(store):
    s, _ = store
    ok = s.write_settings({"LOG_LEVEL": "WARNING"})
    assert "LOG_LEVEL" in ok["applied"]
    bad = s.write_settings({"LOG_LEVEL": "LOUD"})
    assert any(r["key"] == "LOG_LEVEL" for r in bad["rejected"])


def test_empty_secret_leaves_value_untouched(store):
    s, envfile = store
    s.write_settings({"GROQ_API_KEY": "gsk_first"})
    s.write_settings({"GROQ_API_KEY": ""})  # blank = keep
    assert "GROQ_API_KEY=gsk_first" in envfile.read_text(encoding="utf-8")


def test_clear_removes_key(store):
    s, envfile = store
    s.write_settings({"GROQ_API_KEY": "gsk_first"})
    res = s.write_settings({"clear": ["GROQ_API_KEY"]})
    assert "GROQ_API_KEY" in res["cleared"]
    assert "GROQ_API_KEY" not in envfile.read_text(encoding="utf-8")


def test_kimi_alias_mirrored(store):
    s, envfile = store
    s.write_settings({"KIMI_API_KEY": "sk_kimi_123"})
    text = envfile.read_text(encoding="utf-8")
    assert "KIMI_API_KEY=sk_kimi_123" in text
    assert "MOONSHOT_API_KEY=sk_kimi_123" in text  # alias kept consistent


def test_preserves_unmanaged_lines_and_comments(store):
    s, envfile = store
    envfile.write_text(
        "# top comment\n"
        "DS_SECRET_KEY=keep-me-secret-do-not-touch-me-please\n"
        "DS_ADMIN_HASH=$2b$12$keepme\n"
        "\n"
        "GROQ_API_KEY=old\n",
        encoding="utf-8",
    )
    s.write_settings({"GROQ_API_KEY": "new", "AISEC_TAG_THRESHOLD": 55})
    text = envfile.read_text(encoding="utf-8")
    assert "# top comment" in text
    assert "DS_SECRET_KEY=keep-me-secret-do-not-touch-me-please" in text
    assert "DS_ADMIN_HASH=$2b$12$keepme" in text
    assert "GROQ_API_KEY=new" in text
    assert "GROQ_API_KEY=old" not in text
    assert "AISEC_TAG_THRESHOLD=55" in text


def test_restart_required_flagged_for_import_time_keys(store):
    s, _ = store
    res = s.write_settings({"AISEC_BLOCK_THRESHOLD": 42})
    assert "AISEC_BLOCK_THRESHOLD" in res["restart_required"]
    assert res["warnings"]  # a human-readable restart note


def test_newline_injection_rejected(store):
    s, envfile = store
    res = s.write_settings({"DISCORD_WEBHOOK_URL": "https://x/y\nINJECTED=1"})
    assert any(r["key"] == "DISCORD_WEBHOOK_URL" for r in res["rejected"])
    assert "INJECTED" not in envfile.read_text(encoding="utf-8") if envfile.exists() else True


def test_write_applies_to_process_env(store):
    s, _ = store
    import os
    s.write_settings({"DISCORD_WEBHOOK_URL": "https://discord.test/hook"})
    assert os.getenv("DISCORD_WEBHOOK_URL") == "https://discord.test/hook"
