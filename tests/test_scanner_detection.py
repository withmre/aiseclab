"""Tests for scanner IOC scoring functions in external_ai_detector."""
from __future__ import annotations


from defensestack.external_ai_detector import (
    _score_nmap_probes,
    _score_path_traversal,
    _score_scanner_ua,
    _path_scan_sequential_ratio,
)


class TestScannerUAScore:
    def test_nmap_ua_returns_25(self):
        features = {"ai_ua_name": "nmap/7.94", "n_samples": 5}
        assert _score_scanner_ua(features) == 25

    def test_gobuster_ua_returns_25(self):
        features = {"top_ua": "gobuster/3.6", "n_samples": 10}
        assert _score_scanner_ua(features) == 25

    def test_ffuf_ua_returns_25(self):
        features = {"ai_ua_name": "Fuzz Faster U Fool v2.1.0-dev", "n_samples": 3}
        assert _score_scanner_ua(features) == 25

    def test_nikto_ua_returns_25(self):
        features = {"top_ua": "Nikto/2.1.6", "n_samples": 5}
        assert _score_scanner_ua(features) == 25

    def test_sqlmap_ua_returns_25(self):
        features = {"ai_ua_name": "sqlmap/1.7", "n_samples": 5}
        assert _score_scanner_ua(features) == 25

    def test_curl_fixed_returns_10(self):
        features = {
            "ai_ua_name": "curl/7.88.1",
            "n_samples": 5,
            "distinct_header_orders": 1,
        }
        assert _score_scanner_ua(features) == 10

    def test_curl_single_request_no_score(self):
        features = {
            "ai_ua_name": "curl/7.88.1",
            "n_samples": 2,
            "distinct_header_orders": 1,
        }
        assert _score_scanner_ua(features) == 0

    def test_browser_ua_no_score(self):
        features = {"ai_ua_name": "Mozilla/5.0 (X11; Linux x86_64)", "n_samples": 20}
        assert _score_scanner_ua(features) == 0

    def test_empty_features_no_score(self):
        assert _score_scanner_ua({}) == 0


class TestNmapProbeScore:
    def test_two_nmap_probes_returns_20(self):
        features = {
            "sampled_paths": [
                "/nice%20ports%2C/Trinity.txt.bak",
                "/HNAP1",
                "/",
            ]
        }
        assert _score_nmap_probes(features) == 20

    def test_one_nmap_probe_returns_10(self):
        features = {"sampled_paths": ["/HNAP1", "/login", "/admin"]}
        assert _score_nmap_probes(features) == 10

    def test_nmaplowercheck_single_returns_10(self):
        features = {"sampled_paths": ["/nmaplowercheck1234567890", "/", "/favicon.ico"]}
        assert _score_nmap_probes(features) == 10

    def test_no_probes_returns_0(self):
        features = {"sampled_paths": ["/wp-login.php", "/admin", "/login"]}
        assert _score_nmap_probes(features) == 0

    def test_empty_paths_returns_0(self):
        assert _score_nmap_probes({}) == 0
        assert _score_nmap_probes({"sampled_paths": []}) == 0

    def test_evox_and_sdk_count(self):
        features = {"sampled_paths": ["/evox/about", "/sdk", "/api"]}
        assert _score_nmap_probes(features) == 20


class TestPathTraversalScore:
    def test_etc_passwd_returns_15(self):
        features = {"sampled_paths": ["/cgi-bin/../../../../etc/passwd"]}
        assert _score_path_traversal(features) == 15

    def test_encoded_traversal_returns_15(self):
        features = {"sampled_paths": ["/index.php?file=%2e%2e%2f%2e%2e%2fetc%2fpasswd"]}
        assert _score_path_traversal(features) == 15

    def test_double_dot_slash_returns_15(self):
        features = {"sampled_paths": ["/../../../etc/shadow"]}
        assert _score_path_traversal(features) == 15

    def test_normal_paths_return_0(self):
        features = {"sampled_paths": ["/wp-login.php", "/admin", "/index.html"]}
        assert _score_path_traversal(features) == 0

    def test_empty_returns_0(self):
        assert _score_path_traversal({}) == 0


class TestPathScanSequentialRatio:
    def test_alphabetical_scan_high_ratio(self):
        paths = ["/zip", "/zimbra", "/zipfiles", "/zone", "/zoom", "/zope", "/zorum"]
        ratio = _path_scan_sequential_ratio({"sampled_paths": paths})
        assert ratio > 0.3, f"Expected ratio > 0.3, got {ratio}"

    def test_targeted_paths_low_ratio(self):
        paths = ["/wp-login.php", "/phpmyadmin/index.php", "/xmlrpc.php", "/admin/config"]
        ratio = _path_scan_sequential_ratio({"sampled_paths": paths})
        assert ratio < 0.3, f"Expected ratio < 0.3, got {ratio}"

    def test_empty_paths_returns_zero(self):
        assert _path_scan_sequential_ratio({"sampled_paths": []}) == 0.0
        assert _path_scan_sequential_ratio({}) == 0.0

    def test_single_path_returns_zero(self):
        assert _path_scan_sequential_ratio({"sampled_paths": ["/login"]}) == 0.0
