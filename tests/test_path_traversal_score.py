"""Tests for path traversal recon_score fix and scorer integration."""
from __future__ import annotations


from defensestack.external_ai_detector import (
    _score_path_traversal,
    compute_external_ai_score,
)


class TestPathTraversalContributesToReconScore:
    """_score_path_traversal > 0 when LFI paths present."""

    def test_etc_passwd_scores(self):
        features = {"sampled_paths": ["/cgi-bin/../../../../etc/passwd"]}
        assert _score_path_traversal(features) == 15

    def test_shadow_file_scores(self):
        features = {"sampled_paths": ["/../../etc/shadow"]}
        assert _score_path_traversal(features) == 15

    def test_percent_encoded_traversal_scores(self):
        features = {"sampled_paths": ["/path/%2e%2e%2f%2e%2e%2fetc%2fpasswd"]}
        assert _score_path_traversal(features) == 15

    def test_double_encoded_traversal_scores(self):
        features = {"sampled_paths": ["/page?file=%252e%252e/etc/passwd"]}
        assert _score_path_traversal(features) == 15

    def test_normal_paths_zero(self):
        features = {"sampled_paths": ["/wp-login.php", "/index.php", "/admin/login"]}
        assert _score_path_traversal(features) == 0

    def test_no_sampled_paths_zero(self):
        assert _score_path_traversal({}) == 0


class TestComputeScoreIncludesTraversal:
    """compute_external_ai_score() total includes traversal score when LFI present."""

    def _base_features(self, paths=None):
        return {
            "n_samples": 10,
            "sampled_paths": paths or [],
            "apm": None, "cov": None, "hurst": None, "burstiness": None,
            "acf1": None, "lomb_periodicity": None, "pause_ratio": None,
            "retry_after_fail_ms": None, "username_entropy": None,
            "username_lexical_div": None, "password_spray": 0.0,
            "path_entropy": None, "repeat_path_ratio": None,
            "query_entropy": None, "body_lexical_diversity": None,
            "cve_coverage": 0, "technique_diversity": 0,
            "xmlrpc_burst_ratio": None, "tool_rotation": 0,
            "cookie_respect_rate": None, "login_spray_score": 0,
            "ai_ua_match_count": 0, "prompt_leak_count": 0,
            "cti_abuse_score": 0, "cti_shodan_vuln_count": 0,
            "cti_is_hosting": False, "cti_blocklist_hits": 0,
            "retry_jitter": None, "path_compression_ratio": None,
            "query_compression_ratio": None, "distinct_header_orders": 0,
            "ja4_distinct_count": 0, "trap_count": 0, "trap_score_deltas": [],
        }

    def test_lfi_path_increases_score(self):
        base = self._base_features(["/wp-login.php"])
        lfi = self._base_features(["/cgi-bin/../../../../etc/passwd"])
        score_base, _, _ = compute_external_ai_score(base)
        score_lfi, _, signals_lfi = compute_external_ai_score(lfi)
        assert score_lfi > score_base
        assert "path_traversal" in signals_lfi

    def test_nmap_probes_increase_score(self):
        base = self._base_features(["/wp-login.php"])
        nmap = self._base_features(["/HNAP1", "/nice%20ports%2C/Trinity.txt.bak"])
        score_base, _, _ = compute_external_ai_score(base)
        score_nmap, _, signals_nmap = compute_external_ai_score(nmap)
        assert score_nmap > score_base
        assert any("nmap" in s for s in signals_nmap)

    def test_scanner_ua_increases_score(self):
        base = self._base_features()
        scanner = {**self._base_features(), "ai_ua_name": "nmap/7.94"}
        score_base, _, _ = compute_external_ai_score(base)
        score_scanner, _, signals_scanner = compute_external_ai_score(scanner)
        assert score_scanner > score_base
        assert any("scanner_ua" in s for s in signals_scanner)
