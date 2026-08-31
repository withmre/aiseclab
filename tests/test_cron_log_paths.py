"""A cron job installed for the service account must log where that account can write.

Four service-account cron jobs on production had never executed once: the archiver, the
pcap archiver, the weekly calibration refresh, and the hourly `session_sequences`
cap. Every line redirected to `/var/log/aisec-cron.log`, and `/var/log` is
`root:syslog` on stock Debian, so the shell failed the redirect before Python was
reached. Nothing failed loudly, because a cron job that cannot open its log is
indistinguishable from one that ran and printed nothing.

The cost was measured on 2026-08-24: honeypot rotations had accumulated to
12.7 GiB because the archiver that compresses them never ran, and the archive
directory had been frozen since 2026-06-08.

The installers were corrected in 2026-08, and this pins the correction. Root's
own crontab is exempt: `/var/log` is writable for root and is the right place
for a root job's output.
"""
from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent

# Installers that write a crontab for the unprivileged service account.
_SERVICE_USER_INSTALLERS = (
    "deploy/setup_cron.sh",
    "deploy/vps_setup_post_deploy.sh",
)


def test_service_account_cron_never_logs_to_a_root_owned_directory() -> None:
    for relative in _SERVICE_USER_INSTALLERS:
        path = _ROOT / relative
        if not path.exists():
            continue
        offenders = [
            line.strip()
            for line in path.read_text(encoding="utf-8").splitlines()
            # A comment may name the old path to explain why it was abandoned.
            if not line.lstrip().startswith("#")
            and re.search(r">>?\s*/var/log/", line)
        ]
        assert not offenders, (
            f"{relative} redirects cron output into /var/log, which the service "
            f"account cannot write: {offenders}. The redirect fails before the "
            "command runs, so the job silently never executes. Log under the "
            "repository directory the account owns."
        )
