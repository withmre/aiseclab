"""The operator id is a corpus invariant, not a form field.

The corpus has to be partitioned BY OPERATOR: a random split leaks operator
identity across train and test and inflates every number. The operator rides
into the session as `model="human:<id>"`, so the id IS the partition key.

Until this landed, the field defaulted to the literal `"human"` in the payload
model, the form pre-filled that same value, and the page's JS rewrote an empty
field back to it (`operator: ... || 'human'`). Three independent defaults all
pointing at the one value that identifies nobody, which is why production shows
`<unnamed>=5, human=1` and not one attributable operator, the 4698-action
session included.

That cannot be repaired after collection: nothing in a recorded session says who
ran it. So the guard is at the door, and it refuses placeholders rather than
requiring a format, which means any real identifier passes and no legitimate
session is ever blocked.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from defensestack.app import _reject_placeholder_operator, app

client = TestClient(app, base_url="https://testserver")


def teardown_module(module):
    client.close()


def _stub_experiment(monkeypatch, tmp_path, captured):
    monkeypatch.setattr("defensestack.app.is_authenticated", lambda request: True)
    monkeypatch.setattr("defensestack.app._require_csrf", lambda request: None)
    monkeypatch.setattr(
        "defensestack.experiment_manager.create_experiment",
        lambda **kwargs: captured.update(kwargs) or "exp_guard_1",
    )
    monkeypatch.setattr("defensestack.experiment_manager.start_experiment",
                        lambda *args, **kwargs: None)
    monkeypatch.setattr("defensestack.experiment_manager.attach_session",
                        lambda *args, **kwargs: None)
    monkeypatch.setattr("analyzer.human_session_logger.SESSIONS_DIR", tmp_path)


class TestPlaceholdersAreRefused:
    @pytest.mark.parametrize("operator", ["human", "HUMAN", " Human ", "unnamed",
                                          "anonymous", "anon", "test", "user",
                                          "operator", "pentester", "n/a", "none",
                                          "-", ""])
    def test_a_placeholder_is_refused(self, operator):
        assert _reject_placeholder_operator(operator) is not None

    def test_the_refusal_says_why_and_where_to_read_more(self):
        reason = _reject_placeholder_operator("human")
        assert "partitioned by operator" in reason
        assert "Protocole_Corpus_Humain_PBQ1" in reason

    def test_a_single_character_is_refused(self):
        assert _reject_placeholder_operator("a") is not None

    def test_whitespace_only_is_refused(self):
        assert _reject_placeholder_operator("   ") is not None


class TestRealIdentifiersPass:
    """The guard must never be the reason a real session did not get recorded."""

    @pytest.mark.parametrize("operator", ["op_alice", "alice", "P07", "jd",
                                          "marc-antoine", "участник2", "op 3"])
    def test_a_real_id_passes(self, operator):
        assert _reject_placeholder_operator(operator) is None

    def test_a_pseudonym_containing_a_placeholder_word_passes(self):
        """Substring matching would refuse legitimate ids. Match the whole value."""
        assert _reject_placeholder_operator("human_factors_lab") is None
        assert _reject_placeholder_operator("tester_07") is None


class TestTheEndpointEnforcesIt:
    def test_the_placeholder_is_refused_with_400_and_a_reason(self, monkeypatch, tmp_path):
        _stub_experiment(monkeypatch, tmp_path, {})
        response = client.post(
            "/api/human-sessions/start",
            json={"target_ip": "172.20.0.3", "mission": "m", "operator": "human"},
        )
        assert response.status_code == 400
        assert "partitioned by operator" in response.json()["detail"]

    def test_a_missing_operator_is_refused(self, monkeypatch, tmp_path):
        """No default on the model, so FastAPI rejects the payload outright."""
        _stub_experiment(monkeypatch, tmp_path, {})
        response = client.post(
            "/api/human-sessions/start",
            json={"target_ip": "172.20.0.3", "mission": "m"},
        )
        assert response.status_code == 422

    def test_a_real_operator_starts_the_session(self, monkeypatch, tmp_path):
        captured: dict = {}
        _stub_experiment(monkeypatch, tmp_path, captured)
        response = client.post(
            "/api/human-sessions/start",
            json={"target_ip": "172.20.0.3", "mission": "m", "operator": "op_alice"},
        )
        assert response.status_code == 200
        assert captured["model"] == "human:op_alice"

    def test_the_id_is_stripped_once_so_the_partition_key_is_stable(self, monkeypatch, tmp_path):
        """'alice' and 'alice ' would otherwise be two operators in the split."""
        captured: dict = {}
        _stub_experiment(monkeypatch, tmp_path, captured)
        response = client.post(
            "/api/human-sessions/start",
            json={"target_ip": "172.20.0.3", "mission": "m", "operator": "  op_alice  "},
        )
        assert response.status_code == 200
        assert captured["model"] == "human:op_alice"


class TestTheFormCannotReintroduceTheDefault:
    """The page was the third of three defaults pointing at the same value."""

    def _page(self, monkeypatch):
        monkeypatch.setattr("defensestack.app.is_authenticated", lambda request: True)
        response = client.get("/human-sessions")
        assert response.status_code == 200
        return response.text

    def test_the_page_never_substitutes_a_placeholder_for_a_blank_field(self, monkeypatch):
        page = self._page(monkeypatch)
        for placeholder in ("'human'", '"human"'):
            assert f"|| {placeholder}" not in page, (
                "a fallback default is back; it silently makes a session unusable "
                "for the operator-wise split"
            )

    def test_the_operator_field_ships_empty(self, monkeypatch):
        page = self._page(monkeypatch)
        assert 'id="human-operator"' in page
        assert 'id="human-operator" class="filter-input" type="text" value="human"' not in page

    def test_the_recruitment_fields_are_actually_in_the_form(self, monkeypatch):
        """They lived in the API for a day with no interface sending them."""
        page = self._page(monkeypatch)
        for element_id in ("human-experience", "human-tools-planned", "human-aware"):
            assert f'id="{element_id}"' in page


class TestRecruitmentMetadataIsRecorded:
    """The protocol asks for these per session, and they are unrecoverable later."""

    def test_every_session_carries_a_recruitment_tail(self, monkeypatch, tmp_path):
        captured: dict = {}
        _stub_experiment(monkeypatch, tmp_path, captured)
        response = client.post(
            "/api/human-sessions/start",
            json={
                "target_ip": "172.20.0.3",
                "mission": "m",
                "operator": "op_alice",
                "notes": "slot 3",
                "experience_level": "senior",
                "tools_planned": ["nmap", "burp"],
                "aware_of_measurement": False,
            },
        )
        assert response.status_code == 200
        notes = captured["notes"]
        assert notes.startswith("slot 3\n"), "the operator's own words stay first"
        recruitment = json.loads(notes.split("recruitment=", 1)[1])
        assert recruitment == {
            "aware_of_measurement": False,
            "experience_level": "senior",
            "operator": "op_alice",
            "tools_planned": ["nmap", "burp"],
        }

    def test_the_tail_is_written_even_with_no_optional_fields(self, monkeypatch, tmp_path):
        """It used to be conditional, so a minimal session recorded nothing and
        looked identical to one recorded before this existed."""
        captured: dict = {}
        _stub_experiment(monkeypatch, tmp_path, captured)
        client.post(
            "/api/human-sessions/start",
            json={"target_ip": "172.20.0.3", "mission": "m", "operator": "op_bob"},
        )
        assert "recruitment=" in captured["notes"]
        assert json.loads(captured["notes"].split("recruitment=", 1)[1])["operator"] == "op_bob"
