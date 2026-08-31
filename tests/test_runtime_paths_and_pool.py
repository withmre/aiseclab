"""Guards for the three defects found in the 2026-08-05 log audit.

1. Four production call sites resolved the honeypot log by trying the absolute
   `/var/log/honeypot/` path first. On the host that directory is not the
   bind-mount the container writes to, and the pre-deploy pytest gate had left
   an 88-line file there containing only `src_ip: testclient`. CTI, the R&D
   correlator and the scan-storm watchdog all silently read it instead of the
   88,556-line real log. Same parser, same shape, no error.

2. A request crossing the slow threshold left no server-side trace: the alert
   went to Discord and `send_alert` logs nothing on success, so the log could
   neither confirm nor count it.

3. `asyncio.to_thread` ran on CPython's default executor, sized
   `min(32, cpu_count + 4)` — 10 threads on the production box for 80-odd call
   sites, with the blocking webhook POST sharing the same pool.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestHoneypotPathResolution:
    """The bind-mount source must win over the absolute system path."""

    def test_helper_prefers_the_bind_mount_source(self, tmp_path, monkeypatch):
        import project_paths

        repo_dir = tmp_path / "repo-logs"
        system_dir = tmp_path / "system-logs"
        repo_dir.mkdir()
        system_dir.mkdir()
        (repo_dir / "wordpress.ndjson").write_text("real\n", encoding="utf-8")
        (system_dir / "wordpress.ndjson").write_text("vestige\n", encoding="utf-8")

        monkeypatch.setattr(project_paths, "HONEYPOT_LOG_DIR", repo_dir)
        monkeypatch.setattr(project_paths, "HONEYPOT_SYSTEM_LOG_DIR", system_dir)

        resolved = project_paths.honeypot_log_path()
        assert resolved == repo_dir / "wordpress.ndjson"
        assert resolved.read_text(encoding="utf-8") == "real\n"

    def test_helper_falls_back_to_the_system_path(self, tmp_path, monkeypatch):
        """A dev box with no repo-local log still reads the system one."""
        import project_paths

        repo_dir = tmp_path / "repo-logs"
        system_dir = tmp_path / "system-logs"
        repo_dir.mkdir()
        system_dir.mkdir()
        (system_dir / "wordpress.ndjson").write_text("only one\n", encoding="utf-8")

        monkeypatch.setattr(project_paths, "HONEYPOT_LOG_DIR", repo_dir)
        monkeypatch.setattr(project_paths, "HONEYPOT_SYSTEM_LOG_DIR", system_dir)

        assert project_paths.honeypot_log_path() == system_dir / "wordpress.ndjson"

    def test_helper_returns_none_when_neither_exists(self, tmp_path, monkeypatch):
        import project_paths

        monkeypatch.setattr(project_paths, "HONEYPOT_LOG_DIR", tmp_path / "nope")
        monkeypatch.setattr(project_paths, "HONEYPOT_SYSTEM_LOG_DIR", tmp_path / "also-nope")
        assert project_paths.honeypot_log_path() is None

    @pytest.mark.parametrize(
        "module",
        ["defensestack/cti_engine.py", "defensestack/rd_correlator.py", "defensestack/watchdog.py"],
    )
    def test_no_module_inlines_the_system_honeypot_path(self, module):
        """The literal is what drifted; ban it outside project_paths.

        Each of these three modules had its own copy of the two-candidate
        fallback with the absolute path first. One helper, one order.
        """
        source = (REPO_ROOT / module).read_text(encoding="utf-8")
        offenders = [
            (n, line)
            for n, line in enumerate(source.splitlines(), 1)
            if "/var/log/honeypot" in line and not line.lstrip().startswith("#")
        ]
        assert not offenders, (
            f"{module} inlines the system honeypot path instead of calling "
            f"project_paths.honeypot_log_path(): {offenders}"
        )

    def test_ops_monitor_still_lists_the_bind_mount_first(self):
        """ops_monitor keeps a tuple (it tails several candidates); order matters."""
        from defensestack import ops_monitor
        from project_paths import HONEYPOT_LOG_DIR

        assert ops_monitor._HONEYPOT_LOG_PATHS[0] == HONEYPOT_LOG_DIR / "wordpress.ndjson"


class TestTheGateCannotWriteToTheProductionLogDir:
    """The pre-deploy gate runs on the host that owns /var/log/honeypot.

    Redirecting the three module constants per test file was the convention and
    it failed twice: `test_honeypot_wordpress_detection.py` redirected neither
    on the day it was written, and several files redirect `LOG_FILE` but not
    `SEQ_LOG_FILE`. `conftest.py` now sets HP_LOG_DIR before any import.
    """

    def test_conftest_isolates_the_honeypot_log_dir(self):
        import os

        hp_dir = os.environ.get("HP_LOG_DIR", "")
        assert hp_dir, "conftest no longer isolates HP_LOG_DIR"
        assert Path(hp_dir) != Path("/var/log/honeypot")

    @pytest.mark.parametrize(
        "module,constants",
        [
            ("docker/honeypot-wordpress/app.py", ("LOG_FILE", "SEQ_LOG_FILE")),
            ("honeypot/adaptive_engine.py", ("TRAP_LOG",)),
            ("docker/honeypot-wordpress/honeypot/adaptive_engine.py", ("TRAP_LOG",)),
        ],
    )
    def test_log_paths_are_env_derived_not_hardcoded(self, module, constants):
        source = (REPO_ROOT / module).read_text(encoding="utf-8")
        for const in constants:
            assignment = next(
                (
                    line
                    for line in source.splitlines()
                    if line.startswith(f"{const} =")
                ),
                None,
            )
            assert assignment, f"{const} not found in {module}"
            # The literal may appear as the env default; what matters is that
            # the value is derived from HP_LOG_DIR rather than pinned to it.
            assert "HP_LOG_DIR" in assignment, (
                f"{module}:{const} pins the system path; derive it from HP_LOG_DIR "
                "so the pytest gate cannot append to the directory production reads"
            )
            assert not re.match(
                r'^\w+ = Path\(\s*[\'"]/var/log/honeypot', assignment
            ), f"{module}:{const} is a bare literal path"

    def test_the_two_adaptive_engine_copies_stay_identical(self):
        """The docker/ copy is baked into the image; a drifted copy is a silent bug."""
        a = (REPO_ROOT / "honeypot" / "adaptive_engine.py").read_bytes()
        b = (REPO_ROOT / "docker" / "honeypot-wordpress" / "honeypot" / "adaptive_engine.py").read_bytes()
        assert a == b, "honeypot/adaptive_engine.py and its docker/ copy have diverged"

    @pytest.mark.skipif(
        not (REPO_ROOT / "deploy" / "deploy.sh").exists(),
        reason="deploy/ is absent (a public clone)",
    )
    def test_every_file_the_dockerfile_bakes_is_watched_for_drift(self):
        """deploy.sh forces a rebuild on hash drift; the list must cover the COPYs.

        The webhook race that empties the git-diff base has already shipped a
        stale honeypot image twice. The guard only sees files it is told about.
        """
        dockerfile = (REPO_ROOT / "docker" / "honeypot-wordpress" / "Dockerfile").read_text(
            encoding="utf-8"
        )
        copied_files = {
            m.group(1)
            for m in re.finditer(r"^COPY\s+(\S+\.py)\s", dockerfile, re.MULTILINE)
        }
        deploy_sh = (REPO_ROOT / "deploy" / "deploy.sh").read_text(encoding="utf-8")
        watched = set(
            re.search(r'_HONEYPOT_BAKED_FILES="([^"]*)"', deploy_sh).group(1).split()
        )
        missing = copied_files - watched
        assert not missing, (
            f"Dockerfile COPYs {sorted(missing)} but deploy.sh does not hash them: "
            "a change to those files can ride an old image through the webhook race"
        )


class TestSlowRequestLeavesATrace:
    def test_latency_middleware_logs_before_it_alerts(self):
        """A webhook that is cooled down, unset or failing must still leave a line.

        Asserted on the source rather than by driving a slow request: the
        threshold is 8s and no test should sleep that long.
        """
        source = (REPO_ROOT / "defensestack" / "app.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        fn = next(
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.AsyncFunctionDef) and node.name == "_latency_alert"
        )
        body = ast.get_source_segment(source, fn) or ""
        assert "slow request:" in body, "_latency_alert no longer logs slow requests"
        assert "5xx response:" in body, "_latency_alert no longer logs 5xx responses"
        # The log call has to sit outside the alert helper, which is exactly
        # what was missing: send_alert returns silently under cooldown.
        assert "logger.warning" in body


class TestWorkerPoolSizing:
    def test_pool_is_larger_than_the_cpython_default(self, monkeypatch):
        from defensestack.app import _resolve_worker_pool_size

        monkeypatch.delenv("DS_WORKER_THREADS", raising=False)
        monkeypatch.setattr("os.cpu_count", lambda: 6)
        assert _resolve_worker_pool_size() == 36  # CPython default here is 10

    def test_pool_size_is_env_overridable_and_clamped(self, monkeypatch):
        from defensestack.app import _resolve_worker_pool_size

        monkeypatch.setenv("DS_WORKER_THREADS", "24")
        assert _resolve_worker_pool_size() == 24
        monkeypatch.setenv("DS_WORKER_THREADS", "1")
        assert _resolve_worker_pool_size() == 4
        monkeypatch.setenv("DS_WORKER_THREADS", "9999")
        assert _resolve_worker_pool_size() == 128
        monkeypatch.setenv("DS_WORKER_THREADS", "not-a-number")
        assert _resolve_worker_pool_size() >= 16

    def test_lifespan_installs_the_pool_as_the_default_executor(self):
        source = (REPO_ROOT / "defensestack" / "app.py").read_text(encoding="utf-8")
        assert "set_default_executor" in source, (
            "without this, asyncio.to_thread keeps CPython's 10-thread default"
        )

    def test_alerts_do_not_share_the_request_worker_pool(self):
        """A 5s webhook POST must not be able to hold a slot a route is waiting on."""
        from defensestack import app as ds_app

        assert ds_app._ALERT_POOL._max_workers == 2
        source = (REPO_ROOT / "defensestack" / "app.py").read_text(encoding="utf-8")
        fire = re.search(
            r"def _fire_alert_async.*?(?=\n@|\nasync def |\ndef )", source, re.DOTALL
        )
        assert fire, "_fire_alert_async not found"
        assert "_ALERT_POOL.submit" in fire.group(0)
        assert "to_thread" not in fire.group(0), (
            "alert dispatch is back on the shared default executor"
        )
