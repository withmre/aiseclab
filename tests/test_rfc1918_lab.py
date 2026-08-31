"""Tests for is_lab_internal() and RFC1918 whitelist changes in response_pipeline."""
from __future__ import annotations

from defensestack.response_pipeline import is_lab_internal, is_whitelisted


class TestIsLabInternal:
    def test_aiseclab_externalnet(self):
        assert is_lab_internal("172.18.0.3") is True

    def test_aiseclab_labnet(self):
        assert is_lab_internal("172.20.0.4") is True

    def test_other_172_range_not_lab(self):
        assert is_lab_internal("172.16.0.1") is False
        assert is_lab_internal("172.17.0.1") is False
        assert is_lab_internal("172.19.0.1") is False
        assert is_lab_internal("172.31.0.1") is False

    def test_external_ip_not_lab(self):
        assert is_lab_internal("198.51.100.23") is False
        assert is_lab_internal("1.2.3.4") is False

    def test_loopback_not_lab(self):
        assert is_lab_internal("127.0.0.1") is False


class TestIsWhitelisted:
    def test_loopback_127_whitelisted(self):
        result, reason = is_whitelisted("127.0.0.1")
        assert result is True
        assert reason is not None

    def test_172_18_NOT_whitelisted(self):
        # Lab internal Docker IPs must no longer be auto-whitelisted
        result, _ = is_whitelisted("172.18.0.3")
        assert result is False

    def test_172_20_NOT_whitelisted(self):
        result, _ = is_whitelisted("172.20.0.4")
        assert result is False

    def test_10_x_NOT_whitelisted(self):
        # 10.x.x.x no longer auto-whitelisted (not a loopback)
        result, _ = is_whitelisted("10.0.0.1")
        assert result is False

    def test_192_168_NOT_whitelisted(self):
        result, _ = is_whitelisted("192.168.1.100")
        assert result is False

    def test_external_ip_not_whitelisted(self):
        result, _ = is_whitelisted("8.8.8.8")
        assert result is False
