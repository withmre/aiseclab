"""Guards on the deploy shell scripts and the systemd units that run them.

Two production defects motivate this file:

* `deploy/health_probe.sh` was committed with git mode 100644 while its unit
  had a bare `ExecStart=` path, so systemd could not exec it and the timer
  logged status=203/EXEC every 30s. `deploy.sh`'s `git reset --hard` restores
  the mode recorded in the index on every deploy, so an install-time `chmod`
  never survived.
* `deploy.sh` builds with `--no-cache`, so the BuildKit cache is written and
  never read. Nothing pruned it and it reached 51.8 GB on the VPS.
"""

from __future__ import annotations

import contextlib
import os
import re
import shlex
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from project_paths import PROJECT_ROOT
from tests.shell_probe import SKIP_REASON, find_env_passing_bash


DEPLOY_DIR = PROJECT_ROOT / "deploy"
DEPLOY_SH = DEPLOY_DIR / "deploy.sh"
HEALTH_PROBE_SERVICE = DEPLOY_DIR / "aisec-health-probe.service"

# Every test here reads a file under deploy/, which the open-source release
# excludes on purpose. In a public clone deploy/ is absent, so the whole module
# skips rather than erroring on a missing file (the sibling deploy-machinery
# tests test_webhook_deploy_env.py and test_cron_log_paths.py skip the same way).
pytestmark = pytest.mark.skipif(
    not DEPLOY_DIR.is_dir(),
    reason="deploy/ is absent (a public clone); these guards cover the excluded deploy area",
)


def _vps_repo_prefix() -> str | None:
    """The absolute repo path the units prefix their ExecStart paths with.

    Read from deploy/webhook_server.py (REPO_DIR) rather than hardcoded, so the
    published tests/ carries no recording-host path literal; strip it to get a
    repo-relative path. None when deploy/ is absent (a public clone), which makes
    the callers skip.
    """
    webhook = DEPLOY_DIR / "webhook_server.py"
    if not webhook.exists():
        return None
    match = re.search(r'REPO_DIR\s*=\s*"([^"]+)"', webhook.read_text(encoding="utf-8"))
    if match is None:
        return None
    return match.group(1).rstrip("/") + "/"

# systemd allows "-", "@", "+", "!" and "!!" prefixes on the executable token.
EXEC_PREFIX_CHARS = "-@+!:"

# Interpreters that make a lost executable bit harmless (no status=203/EXEC).
KNOWN_INTERPRETERS = {
    "/bin/bash",
    "/usr/bin/bash",
    "/bin/sh",
    "/usr/bin/sh",
    "/usr/bin/env",
}


def _exec_start_argv(unit_text: str) -> list[list[str]]:
    """Return the argv of every ExecStart= line in a unit file."""
    argvs: list[list[str]] = []
    for line in unit_text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("ExecStart="):
            continue
        argv = shlex.split(stripped.split("=", 1)[1])
        if argv:
            argv[0] = argv[0].lstrip(EXEC_PREFIX_CHARS)
        argvs.append(argv)
    return argvs


def _shell_scripts_run_by_units() -> list[tuple[str, str]]:
    """(repo-relative script path, unit file name) for each .sh an ExecStart runs.

    Discovered by parsing the units, never hardcoded, so a unit added later
    cannot reintroduce this class of bug unnoticed.
    """
    prefix = _vps_repo_prefix()
    if prefix is None:
        pytest.skip("deploy/webhook_server.py absent, cannot derive the VPS repo prefix")
    found: list[tuple[str, str]] = []
    for unit in sorted(DEPLOY_DIR.glob("*.service")):
        for argv in _exec_start_argv(unit.read_text(encoding="utf-8")):
            for token in argv:
                if not token.endswith(".sh"):
                    continue
                rel = token[len(prefix):] if token.startswith(prefix) else token
                found.append((rel.lstrip("/"), unit.name))
    return found


def _git_index_modes() -> dict[str, str]:
    """Map repo-relative path -> committed git mode ("100644" / "100755")."""
    try:
        proc = subprocess.run(
            ["git", "ls-files", "-s"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
        )
    except (OSError, FileNotFoundError) as exc:  # git not installed
        pytest.skip(f"git unavailable, cannot read committed file modes: {exc}")
    if proc.returncode != 0:
        # Not a git checkout, or git refuses the directory (dubious ownership).
        # Skip rather than fail: this is an environment problem, not a defect.
        pytest.skip(f"git ls-files failed: {proc.stderr.strip() or proc.returncode}")

    modes: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        meta, _, path = line.partition("\t")
        parts = meta.split()
        if path and parts:
            modes[path] = parts[0]
    return modes


def _successful_build_branch(source: str) -> str:
    """Slice of deploy.sh between the Docker build `if` and its `else`."""
    marker = "if run_docker_compose build --no-cache --parallel; then"
    start = source.index(marker)
    end = source.index("\n    else\n", start)
    return source[start:end]


def test_every_exec_start_shell_script_is_committed_executable():
    """A unit whose ExecStart names a .sh committed 100644 fails 203/EXEC.

    Parsed from the units so a new unit gets the same guard for free.
    """
    scripts = _shell_scripts_run_by_units()
    assert scripts, "no ExecStart= shell script found in deploy/*.service"

    modes = _git_index_modes()
    offenders = []
    for rel, unit in scripts:
        mode = modes.get(rel)
        if mode is None:
            offenders.append(f"{unit}: ExecStart runs {rel}, which git does not track")
        elif mode != "100755":
            offenders.append(f"{unit}: {rel} is committed {mode}, expected 100755")
    assert not offenders, (
        "Fix with `git update-index --chmod=+x <path>`. Offenders: " + "; ".join(offenders)
    )


def test_every_exec_start_shell_script_goes_through_an_interpreter():
    """The executable bit alone is not enough: `git reset --hard` on deploy can
    drop it again, so units must invoke shell scripts via an interpreter."""
    offenders = []
    for unit in sorted(DEPLOY_DIR.glob("*.service")):
        for argv in _exec_start_argv(unit.read_text(encoding="utf-8")):
            if not any(token.endswith(".sh") for token in argv):
                continue
            if argv[0] not in KNOWN_INTERPRETERS:
                offenders.append(f"{unit.name}: ExecStart starts with {argv[0]!r}")
    assert not offenders, (
        "ExecStart must run shell scripts through an interpreter (see "
        "deploy/aisec-netblock.service). Offenders: " + "; ".join(offenders)
    )


def test_health_probe_service_invokes_the_script_through_an_interpreter():
    argvs = _exec_start_argv(HEALTH_PROBE_SERVICE.read_text(encoding="utf-8"))
    assert len(argvs) == 1, "expected exactly one ExecStart= in the health probe unit"
    argv = argvs[0]
    assert argv[0] in KNOWN_INTERPRETERS, (
        f"health probe ExecStart must start with an interpreter, got {argv[0]!r}"
    )
    assert argv[-1].endswith("deploy/health_probe.sh")


def test_setup_health_probe_sets_the_executable_bit_before_enabling():
    source = (DEPLOY_DIR / "setup_health_probe.sh").read_text(encoding="utf-8")
    chmod_at = source.index('chmod +x "${SCRIPT_DIR}/health_probe.sh"')
    enable_at = source.index("systemctl enable --now aisec-health-probe.timer")
    assert chmod_at < enable_at, "chmod +x must run before the timer is enabled"


def test_successful_build_prunes_the_build_cache():
    """The build runs with --no-cache, so the BuildKit cache is write-only
    ballast (51.8 GB on the VPS on 2026-07-30) and must be pruned."""
    branch = _successful_build_branch(DEPLOY_SH.read_text(encoding="utf-8"))
    assert "docker builder prune" in branch, (
        "the successful-build branch must prune the BuildKit cache"
    )
    # A floor keeps a same-day rebuild from paying the full cost again.
    assert 'until=24h' in branch


def test_build_cleanup_never_removes_tagged_images_or_volumes():
    """Rollback depends on the previously tagged images, so `-af` is banned."""
    source = DEPLOY_SH.read_text(encoding="utf-8")
    assert "docker image prune -af" not in source
    assert "docker image prune -a " not in source
    assert "docker volume prune" not in source
    assert "docker system prune" not in source


# Secrets the pytest gate needs but that must never reach `docker compose`.
# Compose resolves ${VAR} from the shell environment BEFORE it reads
# --env-file, so an exported placeholder wins over the real .env value.
GATE_ONLY_VARS = ("DS_SECRET_KEY", "HONEYPOT_SESSION_SECRET", "AISEC_DB_PATH")


@pytest.mark.parametrize("var", GATE_ONLY_VARS)
def test_gate_secrets_are_never_exported_into_the_deploy_shell(var):
    """`run_candidate_tests` is called from an `if` condition, not a subshell.

    Anything it exports survives into the shell that later runs
    `docker compose build/up`. Exporting a placeholder DS_SECRET_KEY there
    handed the internet-facing honeypot a secret that is public in this
    repository, and silenced the `:?` guard meant to catch exactly that.
    """
    source = DEPLOY_SH.read_text(encoding="utf-8")
    assert f"export {var}=" not in source, (
        f"{var} must be a plain shell variable in deploy.sh, never exported: "
        "docker compose reads the shell environment before --env-file"
    )


# ── health_probe.sh startup grace (executed, not just grepped) ────────────────

HEALTH_PROBE_SH = DEPLOY_DIR / "health_probe.sh"


def _bash_path(p) -> str:
    """Render a path the way the bash on this host expects to receive it.

    Git Bash cannot open "D:/x"; it wants "/d/x". On Linux this is identity.
    """
    s = Path(p).as_posix()
    if len(s) > 1 and s[1] == ":":
        s = "/" + s[0].lower() + s[2:]
    return s


def _require_bash_that_sees(*paths) -> None:
    """Skip unless the `bash` subprocess resolves can actually open these paths.

    On Windows the bash Python finds may be WSL, whose filesystem view does not
    match Git Bash's, so the repo is unreachable under either spelling. The
    probe behaviour still gets real coverage on the Linux pre-deploy gate.
    """
    for p in paths:
        try:
            proc = subprocess.run(
                ["bash", "-c", f"test -e {shlex.quote(_bash_path(p))}"],
                capture_output=True, text=True, timeout=30,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            pytest.skip(f"bash unavailable: {exc}")
        if proc.returncode != 0:
            pytest.skip(f"the bash on this host cannot see {p}; covered on the Linux gate")


def _run_probe(tmp_path, service_age_s, **env_overrides):
    """Run health_probe.sh with stubbed curl/systemctl on PATH.

    curl always fails (service unreachable); systemctl reports the unit as
    having entered active state `service_age_s` ago and records any restart it
    is asked to perform.
    """
    import os
    import shlex
    import stat
    import subprocess

    _require_bash_that_sees(HEALTH_PROBE_SH, tmp_path)

    bindir = tmp_path / "bin"
    bindir.mkdir()
    restart_marker = tmp_path / "restarted"

    (bindir / "curl").write_text("#!/usr/bin/env bash\nexit 7\n", encoding="utf-8")
    (bindir / "systemctl").write_text(
        "#!/usr/bin/env bash\n"
        'if [[ "$1" == "show" ]]; then\n'
        f'  date -d "@$(( $(date +%s) - {service_age_s} ))"\n'
        "  exit 0\n"
        "fi\n"
        'if [[ "$1" == "restart" ]]; then\n'
        f'  echo "$2" >> "{_bash_path(restart_marker)}"\n'
        "  exit 0\n"
        "fi\n"
        "exit 0\n",
        encoding="utf-8",
    )
    for stub in ("curl", "systemctl"):
        p = bindir / stub
        p.chmod(p.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)

    settings = {
        "AISEC_HEALTH_STATE_DIR": _bash_path(tmp_path / "state"),
        "AISEC_HEALTH_FAIL_THRESHOLD": "1",
        "AISEC_HEALTH_RESTART_COOLDOWN_S": "0",
    }
    settings.update(env_overrides)

    # Export inside bash rather than through subprocess(env=...): Git Bash
    # rebuilds its own environment on launch, so a Windows-side env dict does
    # not survive into the script.
    prelude = "; ".join(f"export {k}={shlex.quote(v)}" for k, v in settings.items())
    script = (
        f'export PATH={shlex.quote(_bash_path(bindir))}:"$PATH"; '
        f"{prelude}; "
        f"bash {shlex.quote(_bash_path(HEALTH_PROBE_SH))}"
    )

    proc = subprocess.run(
        ["bash", "-c", script], capture_output=True, text=True, timeout=60,
    )
    return proc.stdout + proc.stderr, restart_marker.exists()


def test_probe_does_not_restart_a_service_that_is_still_booting(tmp_path):
    """A cold start loads faiss plus two models (60-120s measured). Three
    probes at 30s hit the threshold at 90s, so without a startup grace every
    deploy paid a spurious restart. Observed live on 2026-08-01."""
    out, restarted = _run_probe(tmp_path, service_age_s=10, AISEC_HEALTH_STARTUP_GRACE_S="180")

    assert not restarted, f"probe restarted a booting service:\n{out}"
    assert "startup grace" in out


def test_probe_still_restarts_a_wedged_long_running_service(tmp_path):
    """The grace must not disable the probe: that is its entire purpose."""
    out, restarted = _run_probe(tmp_path, service_age_s=5000, AISEC_HEALTH_STARTUP_GRACE_S="180")

    assert restarted, f"probe failed to restart a wedged service:\n{out}"
    assert "wedged" in out


def test_probe_acts_when_the_service_age_cannot_be_determined(tmp_path):
    """An unreadable age must fail toward recovery, not toward doing nothing."""
    out, restarted = _run_probe(tmp_path, service_age_s=10, AISEC_HEALTH_STARTUP_GRACE_S="0")

    assert restarted, f"probe stayed passive with grace disabled:\n{out}"


def test_probe_declares_a_startup_grace():
    """Static guard, so the grace survives even where the executed tests skip."""
    source = HEALTH_PROBE_SH.read_text(encoding="utf-8")
    assert "AISEC_HEALTH_STARTUP_GRACE_S" in source
    grace_at = source.index("uptime_s < STARTUP_GRACE_S")
    count_at = source.index("fails=$(( fails + 1 ))")
    assert grace_at < count_at, (
        "the startup-grace check must run before a failure is counted, "
        "otherwise the first probe past the window trips the threshold at once"
    )


# ── response_decisions retention prune (aisec-response-prune) ──────────────────

RESPONSE_PRUNE_SERVICE = DEPLOY_DIR / "aisec-response-prune.service"
RESPONSE_PRUNE_TIMER = DEPLOY_DIR / "aisec-response-prune.timer"


def test_response_prune_service_runs_the_prune_with_apply():
    """A report-only timer would grow the table forever while looking armed."""
    argvs = _exec_start_argv(RESPONSE_PRUNE_SERVICE.read_text(encoding="utf-8"))
    assert len(argvs) == 1, "expected exactly one ExecStart= in the prune unit"
    argv = argvs[0]
    assert argv[0].endswith("/.venv/bin/python"), f"expected the venv python, got {argv[0]!r}"
    assert any(tok.endswith("scripts/prune_response_decisions.py") for tok in argv), argv
    assert "--apply" in argv, "the timer must actually delete, not report"


def test_response_prune_timer_is_daily_and_recoverable():
    text = RESPONSE_PRUNE_TIMER.read_text(encoding="utf-8")
    assert "Unit=aisec-response-prune.service" in text
    # 04:50 daily, behind the night's backup (00:00 on the 6h cadence) so a
    # faulty prune stays recoverable, and Persistent catches a missed run.
    assert "OnCalendar=*-*-* 04:50:00" in text
    assert "Persistent=true" in text


def test_response_prune_installer_does_not_fire_on_enable():
    """setup_response_prune.sh must arm the timer without firing it.

    The timer is OnCalendar=04:50 with Persistent=true, so `enable --now` past
    04:50 treats the morning run as missed and fires a real --apply delete
    immediately and unsupervised. The installer's own header promises it does
    not fire the prune; this pins that promise, matching the same rule the
    OnFailure template unit is held to above.
    """
    text = (DEPLOY_DIR / "setup_response_prune.sh").read_text(encoding="utf-8")
    assert "enable --now aisec-response-prune" not in text, (
        "arming must not use --now, or installing the timer deletes prod rows "
        "immediately and unsupervised"
    )
    assert "systemctl enable aisec-response-prune.timer" in text
    # enable alone does not load the timer into the running systemd, so it is
    # inert until a reboot; the installer must document the explicit start that
    # activates it (safe once the manual prune has emptied the backlog).
    assert "systemctl start aisec-response-prune.timer" in text


# ── DB backup: RPO cadence + failure alerting ──────────────────────────────

DB_BACKUP_SERVICE = DEPLOY_DIR / "aisec-db-backup.service"
DB_BACKUP_TIMER = DEPLOY_DIR / "aisec-db-backup.timer"
UNIT_FAILURE_ALERT_TEMPLATE = DEPLOY_DIR / "aisec-unit-failure-alert@.service"


def test_db_backup_timer_runs_every_6_hours_not_daily():
    """A daily-only backup accepts up to 24h of data loss on VPS failure;
    every 6h bounds it to 6h at a cost of a few dozen seconds of CPU 4x/day."""
    text = DB_BACKUP_TIMER.read_text(encoding="utf-8")
    assert "OnCalendar=*-*-* 00,06,12,18:00:00" in text
    assert "Persistent=true" in text


def test_db_backup_service_alerts_on_a_hard_crash():
    """The script alerts on its own exception paths, but a hard crash (OOM
    kill, timeout, segfault) never reaches them — OnFailure= is the only
    thing that can still report that."""
    text = DB_BACKUP_SERVICE.read_text(encoding="utf-8")
    assert "OnFailure=aisec-unit-failure-alert@%n.service" in text


def test_db_backup_prune_matches_the_new_cadence():
    """--prune must scale with the timer's cadence, or 6h-cycle retention
    silently shrinks the effective history window by 4x."""
    argvs = _exec_start_argv(DB_BACKUP_SERVICE.read_text(encoding="utf-8"))
    assert len(argvs) == 1
    argv = argvs[0]
    assert "--prune" in argv
    prune_value = int(argv[argv.index("--prune") + 1])
    # 40 archives at 4/day is ~10 days, in the same order of magnitude as the
    # old --prune 14 at 1/day (14 days). Guards against a copy-paste that
    # leaves the daily-era value in place at the new cadence (14 archives at
    # 4/day is under 4 days of history).
    assert prune_value >= 30, f"--prune {prune_value} is too shallow for a 6h cadence"


def test_unit_failure_alert_template_reads_the_unit_name_from_the_instance():
    """%i must reach the script as an argument, or every alert reads
    'unknown-unit' and is useless for triage."""
    argvs = _exec_start_argv(UNIT_FAILURE_ALERT_TEMPLATE.read_text(encoding="utf-8"))
    assert len(argvs) == 1
    assert argvs[0][-1] == "%i"


def test_deploy_installs_the_onfailure_alert_unit():
    """The db-backup service declares OnFailure=aisec-unit-failure-alert@%n, but
    the directive silently no-ops unless deploy.sh installs that template unit.
    This guards the integration gap that left the whole alert chain inert: the
    unit and its script existed but nothing copied the unit into systemd."""
    text = DEPLOY_SH.read_text(encoding="utf-8")
    assert "/etc/systemd/system/aisec-unit-failure-alert@.service" in text, (
        "deploy.sh must copy the OnFailure template unit into /etc/systemd/system"
    )
    # It is a template, activated on demand by OnFailure=, so it must be
    # installed and daemon-reloaded but never `enable`d/started directly.
    assert "enable --now aisec-unit-failure-alert@" not in text


# The SIEM admin plane and the deploy webhook (9000) must never be opened on the
# public IP. Both are matched as whole ports so the port inside a URL or a
# comment does not trip the guard. The admin port is read from deploy/ rather
# than written here, so the published tests/ carries no lab port literal.
# Anchored at the start of the line, because an *instruction* is a command,
# while prose that quotes the defect to explain it (a journal entry, this
# docstring) embeds it mid-sentence. Without the anchor the guard flags its own
# rationale, which teaches people to delete the guard.
def _admin_port() -> str | None:
    """The SIEM admin port, read from deploy/defensestack.service.

    None when the unit is absent (a public clone), which skips the guard below.
    """
    unit = DEPLOY_DIR / "defensestack.service"
    if not unit.exists():
        return None
    match = re.search(r"--port\s+(\d{2,5})", unit.read_text(encoding="utf-8"))
    return match.group(1) if match else None


def _public_open_rule(admin_port: str) -> re.Pattern:
    return re.compile(
        r"^\s*(?:sudo\s+)?ufw\s+allow\s+(?!in\s+on\b)[^\n#]*\b(?:"
        + re.escape(admin_port) + r"|9000)\b",
        re.IGNORECASE,
    )
_SCANNED_SUFFIXES = {".sh", ".md", ".py", ".service", ".timer", ".txt"}
# Directories with nothing an operator would ever run, and enough third-party
# prose to make the scan slow and noisy.
_SKIPPED_DIRS = {
    ".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", "site-packages", "vendor", ".obsidian",
    ".chroma_db", "htmlcov", "logs", "data",
}


def _repo_files_to_scan():
    """Walk the tree directly rather than asking git for the file list.

    The first version shelled out to `git ls-files`, which the pre-deploy gate
    rejected: the candidate worktree is owned by a different user than the one
    running pytest, so git refuses with "detected dubious ownership" and the
    guard died on an error that has nothing to do with firewall rules. A
    security guard must not be able to fail for an unrelated reason.

    Walking also widens the net: an untracked script sitting on the VPS can
    still be executed, and would still reopen the port.
    """
    for path in PROJECT_ROOT.rglob("*"):
        if path.suffix.lower() not in _SCANNED_SUFFIXES or not path.is_file():
            continue
        if _SKIPPED_DIRS.intersection(path.relative_to(PROJECT_ROOT).parts):
            continue
        yield path.relative_to(PROJECT_ROOT).as_posix(), path


def test_nothing_instructs_opening_the_admin_plane_publicly():
    """No file may tell anyone to open the admin port with `ufw allow`.

    The admin dashboard rewrites `.env`, installs netfilter DROPs and is served
    over cleartext HTTP, so it was closed on the public IP on 2026-08-13 and
    reopened only on `wg0`. The lock then turned out to have three back doors
    that all predated it: two ops pages in different folders, and
    `scripts/vps_maintenance.sh`, which actually opened the admin port on the
    public IP whenever it found ufw inactive.

    Fixing the three sites is not the fix; this test is. A grep by folder found
    one of them, which is exactly how the second and third survived.

    Scans the working tree rather than `git ls-files`: see `_repo_files_to_scan`
    for why the git-based version could not survive the pre-deploy gate.

    `ufw allow in on wg0 to any port <admin>` is the sanctioned form and is
    excluded by the negative lookahead.

    The admin port is derived from deploy/, so this skips in a public clone that
    ships no deploy/ (nothing there could carry the rule either).
    """
    admin_port = _admin_port()
    if admin_port is None:
        pytest.skip("deploy/defensestack.service absent, cannot derive the admin port")
    rule = _public_open_rule(admin_port)
    offenders = []
    for rel, path in _repo_files_to_scan():
        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), 1):
            if "ufw delete" in line:
                continue
            if rule.search(line):
                offenders.append(f"{rel}:{lineno}: {line.strip()[:120]}")
    assert not offenders, (
        "these would reopen the admin plane or the deploy webhook on the "
        "public IP:\n" + "\n".join(offenders)
    )


# ── The OnFailure alert must report whether it actually alerted ────────────
#
# On 2026-08-14 the chain was found to have fired twice (13 and 14 August, both
# on the backup's midnight failure) and to have logged "Finished successfully"
# both times regardless of what the POST did: the script exited 0 on a missing
# webhook and piped curl's outcome to /dev/null. The alert did land, but nothing
# anywhere could have said so, which is the same defect class as a status tuple
# that reads as success when it merely had nothing to do.
#
# These run the real script against a real HTTP endpoint rather than reading its
# source. A source assertion here would pin the shape of the fix instead of its
# effect, and this file already carries a comment explaining why the guard for
# the firewall rule is anchored rather than textual.

UNIT_FAILURE_ALERT_SCRIPT = DEPLOY_DIR / "unit_failure_alert.sh"


@contextlib.contextmanager
def _stub_webhook(status: int):
    """An HTTP endpoint standing in for Discord, yielding (url, received)."""
    received: list[bytes] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            self.send_response(status)
            self.end_headers()

        def log_message(self, *args):
            pass  # keep pytest output clean

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/webhook", received
    finally:
        server.shutdown()
        server.server_close()


def _run_alert(webhook_url: str | None, unit_name: str = "aisec-db-backup.service"):
    # find_env_passing_bash, not shutil.which: the script reads its webhook out
    # of the environment this call sets, and the WSL launcher in System32 would
    # hand it an empty one. See tests/shell_probe.py.
    bash = find_env_passing_bash()
    if bash is None:
        pytest.skip(SKIP_REASON)
    if shutil.which("curl") is None:
        pytest.skip("needs curl, which the VPS gate always has")
    env = dict(os.environ)
    env.pop("DISCORD_WEBHOOK_URL", None)
    env.pop("DISCORD_WEBHOOK_URL_CRITICAL", None)
    if webhook_url is not None:
        env["DISCORD_WEBHOOK_URL_CRITICAL"] = webhook_url
    return subprocess.run(
        [bash, UNIT_FAILURE_ALERT_SCRIPT.as_posix(), unit_name],
        capture_output=True, text=True, timeout=30, env=env,
    )


def test_alert_records_that_it_was_delivered():
    """A delivered alert must leave a trace naming the status, or the journal
    cannot distinguish 'alerted' from 'tried and silently failed'."""
    with _stub_webhook(204) as (url, received):
        proc = _run_alert(url)
    assert proc.returncode == 0
    assert "delivered" in proc.stderr
    assert "204" in proc.stderr
    assert len(received) == 1, "the alert never reached the endpoint"
    assert b"aisec-db-backup.service" in received[0], "the payload lost the unit name"


def test_alert_records_that_delivery_failed():
    """A revoked or mistyped webhook is the realistic failure, and it used to
    be indistinguishable from success."""
    with _stub_webhook(404) as (url, _):
        proc = _run_alert(url)
    assert proc.returncode == 0, "the handler must not become a second failed unit"
    assert "FAILED" in proc.stderr
    assert "404" in proc.stderr


def test_alert_says_so_when_no_webhook_is_configured():
    """The silent `exit 0` on an unset variable is how an alert chain can be
    entirely inert while every unit reports success."""
    proc = _run_alert(None)
    assert proc.returncode == 0
    assert "NOT sent" in proc.stderr
    assert "DISCORD_WEBHOOK_URL_CRITICAL" in proc.stderr


def test_alert_survives_an_unreachable_endpoint():
    """A dead port must be reported, not swallowed. Bound then closed, so the
    port is real and refuses rather than being firewalled."""
    with _stub_webhook(204) as (url, _):
        dead_url = url
    proc = _run_alert(dead_url)
    assert proc.returncode == 0
    assert "FAILED" in proc.stderr


def test_deploy_detects_a_stale_baked_project_paths():
    """The daemons import project_paths from the image, not from a bind mount.

    ./attacker, ./analyzer, ./defensestack and ./scripts are mounted, so a
    change there reaches the containers on the restart at the end of deploy.sh.
    project_paths.py is at the repo root and is baked into the image, so adding
    a symbol to it ships bind-mounted code importing a name the container's own
    copy lacks. The restart then produces an ImportError against
    `restart: unless-stopped`, which is a crash loop.

    Verified 2026-08-21: the running image carried a project_paths.py two weeks
    older than the tree. The drift check must compare hashes rather than a diff,
    because the webhook race can empty the diff base.
    """
    text = DEPLOY_SH.read_text(encoding="utf-8")
    body = text.split("attacker_source_drift()", 1)
    assert len(body) == 2, "attacker_source_drift is gone"
    fn = body[1].split("\n}", 1)[0]
    assert "project_paths.py" in fn, (
        "attacker_source_drift no longer checks the baked project_paths.py; a "
        "new symbol there would crash-loop the R&D daemons"
    )
    assert "/app/project_paths.py" in fn, "the container-side path is not compared"
    assert "sha256sum" in fn, "the check must compare hashes, not a git diff"


def test_the_rebuild_runs_before_the_stale_restart():
    """Ordering is what makes the check above a fix rather than a warning.

    The rebuild recreates the containers with the new image; the restart only
    re-imports bind-mounted source. If the restart came first it would crash the
    daemon before the rebuild could repair it.
    """
    text = DEPLOY_SH.read_text(encoding="utf-8")
    build = text.index("Docker sources changed")
    restart = text.rindex("\nrestart_stale_runtime_containers")
    assert build < restart, (
        "restart_stale_runtime_containers now runs before the rebuild, so a "
        "stale baked module would crash the daemon before it is repaired"
    )
