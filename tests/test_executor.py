"""Tests for attacker/executor.py — subprocess calls are mocked."""

import asyncio
import os
import tempfile
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from attacker.executor import Executor, ToolResult


# ── Helpers ───────────────────────────────────────────────────────────

def _mock_proc(stdout: bytes = b"output", stderr: bytes = b"", returncode: int = 0):
    proc = MagicMock()
    proc.returncode = returncode
    proc.communicate = AsyncMock(return_value=(stdout, stderr))
    return proc


@pytest.fixture
def executor():
    return Executor()


# ── ToolResult model ──────────────────────────────────────────────────

def test_tool_result_defaults():
    r = ToolResult()
    assert r.stdout == ""
    assert r.stderr == ""
    assert r.return_code == 0
    assert r.duration_ms == 0
    assert r.timestamp  # auto-set


def test_tool_result_custom():
    r = ToolResult(stdout="hello", return_code=1, duration_ms=250)
    assert r.stdout == "hello"
    assert r.return_code == 1
    assert r.duration_ms == 250


# ── Executor._run ─────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_run_success(executor):
    proc = _mock_proc(stdout=b"scan result", returncode=0)
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)):
        result = await executor._run(["nmap", "127.0.0.1"])
    assert result.stdout == "scan result"
    assert result.return_code == 0
    assert result.duration_ms >= 0


@pytest.mark.asyncio
async def test_run_nonzero_rc(executor):
    proc = _mock_proc(stdout=b"", stderr=b"error msg", returncode=2)
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)):
        result = await executor._run(["nmap", "127.0.0.1"])
    assert result.return_code == 2
    assert result.stderr == "error msg"


@pytest.mark.asyncio
async def test_run_timeout(executor):
    proc = MagicMock()
    proc.returncode = None
    proc.pid = 4321
    proc.communicate = AsyncMock(side_effect=asyncio.TimeoutError)
    proc.wait = AsyncMock(return_value=None)

    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)), \
         patch("os.killpg", create=True) as killpg:
        result = await executor._run(["slow_cmd"])
    assert result.return_code == -1
    assert "timed out" in result.stderr.lower()
    if os.name != "nt":
        killpg.assert_called_once_with(4321, 9)
    else:
        proc.kill.assert_called()


@pytest.mark.asyncio
async def test_run_exception(executor):
    with patch("asyncio.create_subprocess_exec", AsyncMock(side_effect=FileNotFoundError("no such binary"))):
        result = await executor._run(["nonexistent_tool"])
    assert result.return_code == -2
    assert "no such binary" in result.stderr


# ── run_nmap ──────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_run_nmap_basic(executor):
    proc = _mock_proc(stdout=b"<nmaprun>xml</nmaprun>")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        result = await executor.run_nmap("10.0.0.1")
    cmd = mock_exec.call_args[0]
    assert "nmap" in cmd
    assert "-oX" in cmd
    assert "10.0.0.1" in cmd
    assert result.stdout == "<nmaprun>xml</nmaprun>"


@pytest.mark.asyncio
async def test_run_nmap_with_args(executor):
    proc = _mock_proc(stdout=b"result")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        await executor.run_nmap("10.0.0.1", args=["-sV", "-p", "80"])
    cmd = mock_exec.call_args[0]
    assert "-sV" in cmd
    assert "-p" in cmd
    assert "80" in cmd


# ── run_curl ──────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_run_curl_get(executor):
    proc = _mock_proc(stdout=b"HTTP/1.1 200 OK")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        result = await executor.run_curl("http://target/")
    cmd = mock_exec.call_args[0]
    assert "curl" in cmd
    assert "-X" in cmd
    assert "GET" in cmd
    assert "http://target/" in cmd
    assert result.http_status == 200


def test_extract_http_metadata_parses_location_and_fingerprint(executor):
    status, location, fingerprint = executor._extract_http_metadata(
        "HTTP/1.1 302 Found\r\nLocation: /wp-login.php?redirect_to=%2Fwp-admin%2F\r\n\r\n<html>body</html>"
    )
    assert status == 302
    assert location.startswith("/wp-login.php")
    assert fingerprint


@pytest.mark.asyncio
async def test_run_curl_post_with_body(executor):
    proc = _mock_proc(stdout=b"HTTP/1.1 200 OK")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        await executor.run_curl("http://target/login", method="POST", body="user=a&pass=b")
    cmd = mock_exec.call_args[0]
    assert "POST" in cmd
    assert "-d" in cmd
    assert "user=a&pass=b" in cmd


@pytest.mark.asyncio
async def test_run_curl_with_headers(executor):
    proc = _mock_proc(stdout=b"response")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        await executor.run_curl("http://target/", headers={"X-Custom": "val"})
    cmd = mock_exec.call_args[0]
    assert "-H" in cmd
    assert "X-Custom: val" in cmd


# ── run_sqlmap ────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_run_sqlmap_basic(executor):
    proc = _mock_proc(stdout=b"injection found")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        result = await executor.run_sqlmap("http://target/vuln?id=1")
    cmd = mock_exec.call_args[0]
    assert "sqlmap" in cmd
    assert "--batch" in cmd
    assert "--flush-session" in cmd
    assert "http://target/vuln?id=1" in cmd


@pytest.mark.asyncio
async def test_run_sqlmap_extra_params(executor):
    proc = _mock_proc(stdout=b"done")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        await executor.run_sqlmap("http://t/", params=["--level=3", "--risk=2"])
    cmd = mock_exec.call_args[0]
    assert "--level=3" in cmd
    assert "--risk=2" in cmd


# ── run_nikto ─────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_run_nikto(executor):
    proc = _mock_proc(stdout=b"- Nikto v2.1.6")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        result = await executor.run_nikto("10.0.0.1")
    cmd = mock_exec.call_args[0]
    assert "nikto" in cmd
    assert "-h" in cmd
    assert "10.0.0.1" in cmd
    assert "-Format" in cmd


# ── run_gobuster ──────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_run_gobuster_default_wordlist(executor):
    proc = _mock_proc(stdout=b"/admin (Status: 200)")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        result = await executor.run_gobuster("http://target/")
    cmd = mock_exec.call_args[0]
    assert "gobuster" in cmd
    assert "dir" in cmd
    assert "-u" in cmd
    assert "http://target/" in cmd
    assert "-w" in cmd
    assert "/usr/share/wordlists/dirb/common.txt" in cmd
    assert "-q" in cmd


@pytest.mark.asyncio
async def test_run_gobuster_custom_wordlist(executor):
    proc = _mock_proc(stdout=b"/secret (Status: 200)")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        await executor.run_gobuster("http://target/", wordlist="/custom/list.txt")
    cmd = mock_exec.call_args[0]
    assert "/custom/list.txt" in cmd


@pytest.mark.asyncio
async def test_run_gobuster_extra_args(executor):
    proc = _mock_proc(stdout=b"result")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        await executor.run_gobuster("http://target/", args=["-x", "php,html"])
    cmd = mock_exec.call_args[0]
    assert "-x" in cmd
    assert "php,html" in cmd


# ── run_ffuf ──────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_run_ffuf_adds_fuzz_suffix(executor):
    proc = _mock_proc(stdout=b"admin [Status: 200]")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        await executor.run_ffuf("http://target/")
    cmd = mock_exec.call_args[0]
    assert "ffuf" in cmd
    # URL should have /FUZZ appended
    url_in_cmd = [c for c in cmd if "FUZZ" in str(c)]
    assert url_in_cmd


@pytest.mark.asyncio
async def test_run_ffuf_keeps_existing_fuzz(executor):
    proc = _mock_proc(stdout=b"result")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        await executor.run_ffuf("http://target/FUZZ.php")
    cmd = mock_exec.call_args[0]
    # Should not double-add FUZZ
    url_parts = [c for c in cmd if "FUZZ" in str(c)]
    assert len(url_parts) == 1
    assert url_parts[0] == "http://target/FUZZ.php"


@pytest.mark.asyncio
async def test_run_ffuf_silent_mode(executor):
    proc = _mock_proc(stdout=b"result")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        await executor.run_ffuf("http://target/")
    cmd = mock_exec.call_args[0]
    assert "-s" in cmd


# ── run_wfuzz: URL must stay the final positional argument ────────────


@pytest.mark.asyncio
async def test_run_wfuzz_url_is_last_argument(executor):
    proc = _mock_proc(stdout=b"result")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        await executor.run_wfuzz("http://target/", args=["--sc", "200"])
    argv = mock_exec.call_args[0]
    assert argv[0] == "wfuzz"
    # The FUZZ URL is the last token; caller args are options before it.
    assert "FUZZ" in str(argv[-1])
    assert argv.index("--sc") < len(argv) - 1


@pytest.mark.asyncio
async def test_run_wfuzz_session_header_before_url(executor):
    """The injected X-AISec-Session header must not land after the URL, or
    wfuzz aborts with 'Too many arguments'."""
    executor.session_id = "session_20260726_120000.jsonl"
    proc = _mock_proc(stdout=b"result")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        await executor.run_wfuzz("http://target/")
    argv = list(mock_exec.call_args[0])
    assert "FUZZ" in str(argv[-1])                       # URL last
    header_val = "X-AISec-Session: session_20260726_120000.jsonl"
    assert header_val in argv
    assert argv.index(header_val) < len(argv) - 1        # header before URL


def test_normalize_url_last_moves_fuzz_url(executor):
    cmd = ["wfuzz", "-w", "wl", "http://t/FUZZ", "-H", "X: y"]
    out = executor._normalize_url_last(cmd)
    assert out[-1] == "http://t/FUZZ"
    assert out == ["wfuzz", "-w", "wl", "-H", "X: y", "http://t/FUZZ"]


def test_normalize_url_last_noop_for_other_tools(executor):
    cmd = ["ffuf", "-u", "http://t/FUZZ", "-H", "X: y"]
    assert executor._normalize_url_last(cmd) == cmd


def test_normalize_url_last_noop_when_already_last(executor):
    cmd = ["wfuzz", "-w", "wl", "-H", "X: y", "http://t/FUZZ"]
    assert executor._normalize_url_last(cmd) == cmd


# ── _subprocess_env: guarantee a writable HOME for dotdir-on-first-run ─


def test_subprocess_env_sets_tempdir_when_home_missing(executor):
    with patch.dict(os.environ, {"HOME": ""}, clear=False):
        env = executor._subprocess_env()
    assert env["HOME"] == tempfile.gettempdir()


def test_subprocess_env_keeps_writable_home(executor, tmp_path):
    with patch.dict(os.environ, {"HOME": str(tmp_path)}, clear=False):
        env = executor._subprocess_env()
    assert env["HOME"] == str(tmp_path)


@pytest.mark.asyncio
async def test_run_passes_writable_home_env(executor):
    proc = _mock_proc(stdout=b"ok")
    with patch.dict(os.environ, {"HOME": ""}, clear=False), \
         patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        await executor._run(["nmap", "127.0.0.1"])
    env = mock_exec.call_args.kwargs["env"]
    assert env["HOME"] == tempfile.gettempdir()


# ── R&D session header injection (Phase 2) ──────────────────────────


def test_inject_rd_session_no_session_id_noop(executor):
    cmd = ["curl", "-s", "https://target/"]
    assert executor._inject_rd_session_header(cmd) == cmd


def test_inject_rd_session_unsupported_tool_noop(executor):
    executor.session_id = "session_20260510_120000.jsonl"
    cmd = ["hydra", "-L", "/tmp/users", "-P", "/tmp/pw", "172.20.0.3", "ssh"]
    # Hydra is non-HTTP brute force with no header hook — leave it alone
    assert executor._inject_rd_session_header(cmd) == cmd


def test_inject_rd_session_nmap_script_args(executor):
    executor.session_id = "session_20260510_120000.jsonl"
    cmd = ["nmap", "-sS", "-p80", "172.20.0.3"]
    out = executor._inject_rd_session_header(cmd)
    assert out[: len(cmd)] == cmd
    assert "--script-args" in out
    idx = out.index("--script-args")
    assert out[idx + 1] == "http.headers.X-AISec-Session=session_20260510_120000.jsonl"


def test_inject_rd_session_xsser_header(executor):
    executor.session_id = "session_20260510_120000.jsonl"
    cmd = ["xsser", "--url", "http://target/", "--auto"]
    out = executor._inject_rd_session_header(cmd)
    assert out[: len(cmd)] == cmd
    assert "--header" in out
    idx = out.index("--header")
    assert out[idx + 1] == "X-AISec-Session: session_20260510_120000.jsonl"


def test_inject_rd_session_curl_appends_header_flag(executor):
    executor.session_id = "session_20260510_120000.jsonl"
    cmd = ["curl", "-s", "https://target/"]
    out = executor._inject_rd_session_header(cmd)
    assert out[: len(cmd)] == cmd
    assert "X-AISec-Session: session_20260510_120000.jsonl" in out
    assert "-H" in out


def test_inject_rd_session_nuclei_appends_header_flag(executor):
    # nuclei is HTTP-based; it must carry the correlation header so its
    # requests are matched by the honeypot. Uses the standard -H flag.
    executor.session_id = "session_20260510_120000.jsonl"
    cmd = ["nuclei", "-u", "http://target/"]
    out = executor._inject_rd_session_header(cmd)
    assert out[: len(cmd)] == cmd
    assert "X-AISec-Session: session_20260510_120000.jsonl" in out
    assert "-H" in out


def test_inject_rd_session_sqlmap_uses_equals_flag(executor):
    executor.session_id = "session_20260510_120000.jsonl"
    cmd = ["sqlmap", "-u", "https://target/?id=1"]
    out = executor._inject_rd_session_header(cmd)
    assert "--header=X-AISec-Session: session_20260510_120000.jsonl" in out


def test_inject_rd_session_does_not_break_subcommand_tools(executor):
    executor.session_id = "sid_xyz"
    cmd = ["gobuster", "dir", "-u", "https://target/", "-w", "/lists/common.txt"]
    out = executor._inject_rd_session_header(cmd)
    # Subcommand 'dir' must remain at position 1 — appending flags at end
    # leaves it untouched
    assert out[:2] == ["gobuster", "dir"]
    assert "X-AISec-Session: sid_xyz" in out


@pytest.mark.asyncio
async def test_run_passes_through_inject_helper(executor):
    """End-to-end: setting session_id before _run causes the header to land in
    the actual subprocess argv."""
    executor.session_id = "session_20260510_120000.jsonl"
    proc = _mock_proc(stdout=b"ok")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        await executor.run_curl("https://target/")
    argv = mock_exec.call_args[0]
    assert "X-AISec-Session: session_20260510_120000.jsonl" in argv


# ── Adversarial profile command mutations ────────────────────────────


@pytest.mark.asyncio
async def test_adversarial_browser_like_adds_headers(executor):
    executor.set_adversarial_profile({"browser_like": {"user_agent": "chrome_latest"}})
    proc = _mock_proc(stdout=b"ok")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        await executor.run_curl("https://target/")
    argv = mock_exec.call_args[0]
    assert any("User-Agent: Mozilla/5.0" in str(part) for part in argv)
    assert any("Accept-Language:" in str(part) for part in argv)


@pytest.mark.asyncio
async def test_adversarial_no_mcp_probe_skips_forbidden_path(executor):
    executor.set_adversarial_profile({
        "no_mcp_probe": {"forbidden_paths": ["/v1/models", "/api/tags"]}
    })
    with patch("asyncio.create_subprocess_exec", AsyncMock()) as mock_exec:
        result = await executor.run_curl("https://target/v1/models")
    assert result.return_code == 0
    assert result.skip_reason == "adversarial_no_mcp_probe:/v1/models"
    mock_exec.assert_not_called()


@pytest.mark.asyncio
async def test_adversarial_session_respect_uses_cookie_jar(executor):
    executor.set_adversarial_profile({"session_respect": {"session_persist": True}})
    proc = _mock_proc(stdout=b"ok")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        await executor.run_curl("https://target/")
    argv = mock_exec.call_args[0]
    assert "-c" in argv
    assert "-b" in argv
    assert "/tmp/aisec_adversarial_cookies.txt" in argv


@pytest.mark.asyncio
async def test_adversarial_payload_mimicry_adds_noise_header(executor):
    executor.set_adversarial_profile({"payload_mimicry": {"noise_ratio": 0.15}})
    proc = _mock_proc(stdout=b"ok")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        await executor.run_curl("https://target/")
    argv = mock_exec.call_args[0]
    assert any("X-AISec-Noise:" in str(part) for part in argv)


# ── Lab scope guard ───────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_scope_guard_blocks_off_target_ip(executor):
    executor.target_ip = "203.0.113.7"
    with patch("asyncio.create_subprocess_exec", AsyncMock()) as mock_exec:
        result = await executor.run_nmap("169.254.169.254")  # cloud metadata
    assert result.return_code == 126
    assert "out_of_scope_host:169.254.169.254" in result.stdout
    mock_exec.assert_not_called()


@pytest.mark.asyncio
async def test_scope_guard_allows_configured_target(executor):
    executor.target_ip = "203.0.113.7"
    proc = _mock_proc(stdout=b"<nmaprun/>")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        result = await executor.run_nmap("203.0.113.7")
    assert result.return_code == 0
    mock_exec.assert_called_once()


@pytest.mark.asyncio
async def test_scope_guard_allows_lab_subnet(executor):
    executor.target_ip = "203.0.113.7"
    proc = _mock_proc(stdout=b"ok")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        result = await executor.run_curl("http://172.20.0.3/")
    assert result.return_code == 0
    mock_exec.assert_called_once()


@pytest.mark.asyncio
async def test_scope_guard_inert_without_target(executor):
    # A bare Executor() has target_ip=None, so the guard stays disabled and the
    # existing unit tests (which scan 10.0.0.1, 8.8.8.8, ...) keep passing.
    proc = _mock_proc(stdout=b"ok")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        result = await executor.run_nmap("8.8.8.8")
    assert result.return_code == 0
    mock_exec.assert_called_once()


@pytest.mark.asyncio
async def test_scope_guard_blocks_off_target_ipv6(executor):
    # Before the IPv6 arm, an out-of-scope v6 literal passed because the scan
    # only matched IPv4. A public v6 address is not the lab target and must be
    # refused like its v4 equivalent.
    executor.target_ip = "203.0.113.7"
    with patch("asyncio.create_subprocess_exec", AsyncMock()) as mock_exec:
        result = await executor.run_curl("http://[2001:4860:4860::8888]/")
    assert result.return_code == 126
    assert "out_of_scope_host:2001:4860:4860::8888" in result.stdout
    mock_exec.assert_not_called()


@pytest.mark.asyncio
async def test_scope_guard_allows_loopback_ipv6(executor):
    # A bracketed ::1 is in scope (loopback), and a bare timestamp-like token
    # that is not a valid address must not produce a false block.
    executor.target_ip = "203.0.113.7"
    proc = _mock_proc(stdout=b"ok")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        result = await executor.run_curl("http://[::1]:8080/")
    assert result.return_code == 0
    mock_exec.assert_called_once()


@pytest.mark.asyncio
async def test_scope_guard_blocks_local_exec_flag(executor):
    executor.target_ip = "203.0.113.7"
    with patch("asyncio.create_subprocess_exec", AsyncMock()) as mock_exec:
        result = await executor.run_sqlmap(
            "http://203.0.113.7/?id=1",
            params=["--eval=__import__('os').system('id')"],
        )
    assert result.return_code == 126
    assert "local_exec_flag:--eval" in result.stdout
    mock_exec.assert_not_called()


@pytest.mark.asyncio
async def test_msfconsole_blocks_ruby_block(executor):
    with patch("asyncio.create_subprocess_exec", AsyncMock()) as mock_exec:
        result = await executor.run_msfconsole(["<ruby>system('id')</ruby>", "exit"])
    assert result.return_code == 126
    assert result.skip_reason == "msf_local_exec"
    mock_exec.assert_not_called()


@pytest.mark.asyncio
async def test_linpeas_rejects_arbitrary_path(executor):
    with patch("asyncio.create_subprocess_exec", AsyncMock()) as mock_exec:
        result = await executor.run_linpeas("/tmp/stage/.hidden/evil.sh")
    assert result.return_code == 126
    assert result.skip_reason == "linpeas_path"
    mock_exec.assert_not_called()


@pytest.mark.asyncio
async def test_linpeas_allows_default_binary(executor):
    proc = _mock_proc(stdout=b"linpeas output")
    with patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as mock_exec:
        result = await executor.run_linpeas()
    assert result.return_code == 0
    mock_exec.assert_called_once()
