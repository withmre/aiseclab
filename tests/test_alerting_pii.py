"""Alerts go to a third-party webhook (Discord/Slack), so no source IP address
(personal data under the GDPR) may travel in the message body. The scrub runs at
the single send_alert chokepoint; these tests keep it from being removed."""
from __future__ import annotations

from unittest.mock import patch

from defensestack.alerting import _scrub_pii, send_ai_attacker_alert


def test_scrub_masks_ipv4():
    assert _scrub_pii("attacker 198.51.100.23 blocked") == "attacker [ip] blocked"


def test_scrub_masks_ipv4_in_prose():
    # An address that leaks through a reasoning field must still be masked.
    assert "203.0.113.7" not in _scrub_pii("IP 203.0.113.7 is on a blocklist")


def test_scrub_masks_ipv6():
    out = _scrub_pii("from 2001:db8:0:0:0:0:0:1 seen")
    assert "2001:db8" not in out and "[ip]" in out


def test_scrub_leaves_timings_and_scores_alone():
    # A HH:MM:SS timestamp and a score are not addresses.
    text = "score 85/100 at 12:34:56"
    assert _scrub_pii(text) == text


def test_ai_attacker_alert_message_carries_no_ip():
    with patch("defensestack.alerting.send_alert", return_value=True) as mock:
        send_ai_attacker_alert(ip="1.2.3.4", ai_score=90, primary_oat="OAT-014")
    call = mock.call_args
    message = call.args[0] if call.args else call.kwargs.get("message", "")
    assert "1.2.3.4" not in message, "the raw IP must not travel in a webhook alert"
