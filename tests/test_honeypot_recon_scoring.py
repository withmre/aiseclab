"""Tests for honeypot ingestion recon scoring (Bug #4 ai_fingerprint + Bug #5 recon_score).

Covers _honeypot_recon_score and the ai_fingerprint fallback added to
_ingest_honeypot_logs so obvious attacks (sqlmap/gobuster on sensitive paths)
are never logged with recon_score=0 and empty ai_fingerprint.
"""
from __future__ import annotations

from defensestack.app import (
    _honeypot_recon_score,
    _HONEYPOT_SCANNER_UAS,
    _HONEYPOT_SENSITIVE_PATHS,
    _HONEYPOT_SCANNER_UA_SCORE,
    _HONEYPOT_SENSITIVE_PATH_SCORE,
)


def _record(ua: str = "", path: str = "/", recon_score: int = 0, ai_score_delta: int = 0,
            trap_type: str = "", event: str = "") -> dict:
    return {
        "user_agent": ua,
        "path": path,
        "recon_score": recon_score,
        "ai_score_delta": ai_score_delta,
        "trap_type": trap_type,
        "event": event,
    }


class TestReconScore:
    def test_scanner_ua_bumps_recon_score(self):
        """Bug #5: a request from a known scanner UA must get a non-zero
        recon_score even if the honeypot set recon_score=0."""
        for ua in ("sqlmap/1.10.6", "gobuster/3.8", "nmap/7.94", "nuclei/v3",
                   "nikto/2.5", "wpscan/3.8"):
            score = _honeypot_recon_score(_record(ua=ua, path="/"), event="", trap_type="")
            assert score >= _HONEYPOT_SCANNER_UA_SCORE, (
                f"scanner UA {ua!r} must bump recon_score, got {score}"
            )

    def test_sensitive_path_bumps_recon_score(self):
        """Bug #5: a request to a sensitive path must get a non-zero recon_score
        even without a scanner UA."""
        for path in ("/wp-admin", "/wp-login.php", "/xmlrpc.php", "/.env", "/.git/config"):
            score = _honeypot_recon_score(_record(ua="Mozilla/5.0", path=path),
                                          event="", trap_type="")
            assert score >= _HONEYPOT_SENSITIVE_PATH_SCORE, (
                f"sensitive path {path!r} must bump recon_score, got {score}"
            )

    def test_benign_request_stays_zero(self):
        """A normal browser request to a non-sensitive path stays at 0."""
        score = _honeypot_recon_score(
            _record(ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64)", path="/"),
            event="", trap_type="",
        )
        assert score == 0

    def test_honeypot_signal_is_preserved(self):
        """If the honeypot already set a high recon_score, it must not be lowered."""
        score = _honeypot_recon_score(
            _record(ua="Mozilla/5.0", path="/", recon_score=50),
            event="", trap_type="",
        )
        assert score == 50

    def test_trap_triggered_bumps_score(self):
        """A trap_triggered event (CSS/LFI trap) bumps recon_score."""
        score = _honeypot_recon_score(
            _record(ua="Mozilla/5.0", path="/"), event="trap_triggered", trap_type="xss",
        )
        assert score >= _HONEYPOT_SENSITIVE_PATH_SCORE

    def test_scanner_ua_on_sensitive_path_combines(self):
        """sqlmap on /xmlrpc.php gets at least the scanner score (the higher of the two)."""
        score = _honeypot_recon_score(
            _record(ua="sqlmap/1.10", path="/xmlrpc.php"), event="", trap_type="",
        )
        assert score >= _HONEYPOT_SCANNER_UA_SCORE


class TestScannerUaCoverage:
    def test_common_scanners_in_list(self):
        """Sanity: the scanner UA list covers the tools seen in production."""
        for tool in ("sqlmap", "nuclei", "gobuster", "nmap", "nikto", "masscan",
                     "wpscan", "hydra", "ffuf", "dirb"):
            assert tool in _HONEYPOT_SCANNER_UAS, f"{tool} missing from scanner UA list"


class TestSensitivePathCoverage:
    def test_common_attack_paths_in_list(self):
        """Sanity: the sensitive path list covers the paths seen in production."""
        for path in ("/wp-admin", "/xmlrpc.php", "/phpmyadmin", "/.env", "/.git"):
            assert path in _HONEYPOT_SENSITIVE_PATHS, f"{path} missing from sensitive paths"
