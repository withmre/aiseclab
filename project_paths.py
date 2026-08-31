"""Canonical project-root anchored paths for AISecLab.

This avoids runtime drift when modules are imported from a different current
working directory (repo root, `deploy/`, tests, ad-hoc scripts, etc.).
"""

from __future__ import annotations

import os
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent
DATA_DIR = PROJECT_ROOT / "data"
LOG_DIR = PROJECT_ROOT / "logs"
SESSIONS_DIR = LOG_DIR / "sessions"
KNOWLEDGE_DIR = LOG_DIR / "knowledge"
PCAP_DIR = LOG_DIR / "pcap"
BACKUPS_DIR = PROJECT_ROOT / "backups"
HONEYPOT_LOG_DIR = LOG_DIR / "honeypot"

# The honeypot container writes to /var/log/honeypot *inside the container*,
# which docker-compose bind-mounts from HONEYPOT_LOG_DIR. On the host that same
# absolute path is a different directory, and anything that ever ran as root or
# under the pre-deploy pytest gate can leave a file there. Consumers running on
# the host must therefore look at the bind-mount source first.
HONEYPOT_SYSTEM_LOG_DIR = Path("/var/log/honeypot")


def honeypot_log_path(name: str = "wordpress.ndjson") -> Path | None:
    """Return the readable honeypot log named `name`, or None if there is none.

    Order matters and is the whole point of this helper. Five call sites used to
    inline the two candidates with the absolute path first; on 2026-08-05 the
    pre-deploy gate created an 88-line /var/log/honeypot/wordpress.ndjson
    containing nothing but `src_ip: testclient`, and every one of them silently
    switched to it while the real log held 88,556 lines from 55 distinct IPs.
    Same shape, same parser, no error: CTI, the R&D correlator and the
    scan-storm watchdog all read test traffic for hours.

    The bind-mount source wins because it is the only path the running honeypot
    actually appends to.
    """
    for candidate in (HONEYPOT_LOG_DIR / name, HONEYPOT_SYSTEM_LOG_DIR / name):
        if candidate.exists():
            return candidate
    return None


def load_env(**kwargs) -> bool:
    """Load the project `.env`, tolerating a byte-order mark.

    Every module that needs `.env` calls this rather than `load_dotenv()`, and a
    test enforces that, because the bare call has one failure mode that is
    invisible and total.

    `python-dotenv` reads with plain UTF-8, so a `.env` saved with a BOM (which
    is what Windows PowerShell 5.1's `Out-File` and Notepad's "UTF-8" both
    write) yields a first key with `\\ufeff` glued to its name. The variable the
    first line meant to set is then simply absent, and the process falls back to
    whatever default that setting has, with no error anywhere. The repository's
    own `.env` had this on the development machine: the first line set
    `DS_SECRET_KEY`, and what reached `os.environ` was a key no code looks up.

    The malformed name is not inert either. It travels into every child process,
    and a shell that cannot name it fails to parse its own environment, which is
    how this was found: eleven shell tests that passed alone failed in the full
    suite, because a module collected later had imported `.env` in between.

    `utf-8-sig` strips the mark when present and is identical to `utf-8` when it
    is not, so this is safe on every platform.
    """
    from dotenv import load_dotenv

    kwargs.setdefault("encoding", "utf-8-sig")
    return load_dotenv(**kwargs)


def get_data_disk_path() -> Path:
    """Return an existing path on the same volume as project data.

    On Windows, `shutil.disk_usage("/")` targets the current drive root, which
    can differ from the volume that actually stores AISecLab data. Prefer the
    configured data directory (or its nearest existing parent) so health checks
    and disk guards inspect the right filesystem.
    """
    raw = Path(os.getenv("DATA_DIR", str(DATA_DIR))).expanduser()
    for candidate in (raw, raw.parent, PROJECT_ROOT):
        try:
            resolved = candidate.resolve()
        except Exception:
            resolved = candidate
        if resolved.exists():
            return resolved
    return PROJECT_ROOT
