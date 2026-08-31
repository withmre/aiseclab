"""Find a bash that actually inherits the environment it is handed.

The shell tests for `deploy/rollback_lib.sh` and `deploy/unit_failure_alert.sh`
drive a real bash and pass every stub through `env=`. `shutil.which("bash")` is
not enough to find one on a Windows development host.

Windows ships `C:\\Windows\\System32\\bash.exe`, the WSL launcher. It is a real
executable named bash, it answers `bash -c` with a real shell, and it returns 0,
so every name-based check accepts it. What it does not do is carry the Windows
environment into the Linux side: variables handed to it through `env=` arrive
empty unless they are listed in `WSLENV`. Whether it or Git Bash wins is decided
by PATH order, which differs between the shell a developer runs pytest from and
the one CI uses, so the same tree passes under one and fails under the other.

The failure is worse than a plain error because it looks like a shell bug. With
`LIB` empty the harness runs `source ""`, and bash reports
`line 10: : No such file or directory` next to a syntax error from elsewhere in
its startup, which reads as a broken script rather than a missing variable. This
cost a session's worth of bisection on 2026-08-21 before the cause was measured
rather than inferred.

So candidates are probed for the property the callers actually need. A binary is
accepted only if a variable passed through `env=` comes back out.
"""
from __future__ import annotations

import functools
import os
import shutil
import subprocess
from pathlib import Path

# Checked in this order. The first entry is whatever PATH resolves, so a host
# with one sane bash needs no special casing; the rest are the usual Git for
# Windows locations, which are the ones that pass the probe when PATH does not.
_EXTRA_CANDIDATES = (
    r"C:\Program Files\Git\usr\bin\bash.exe",
    r"C:\Program Files\Git\bin\bash.exe",
    r"C:\Program Files (x86)\Git\usr\bin\bash.exe",
    "/bin/bash",
    "/usr/bin/bash",
)

_PROBE_VAR = "AISEC_BASH_ENV_PROBE"
_PROBE_VALUE = "inherited"


def _inherits_environment(binary: str) -> bool:
    try:
        proc = subprocess.run(
            [binary, "-c", f'printf %s "${_PROBE_VAR}"'],
            capture_output=True,
            text=True,
            timeout=30,
            env={**os.environ, _PROBE_VAR: _PROBE_VALUE},
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0 and proc.stdout.strip() == _PROBE_VALUE


@functools.lru_cache(maxsize=1)
def find_env_passing_bash() -> str | None:
    """A bash whose child sees variables passed through `env=`, or None.

    Cached: the probe spawns a process, and the shell tests call this once per
    test. None means skip, never fail: a host without a usable bash has nothing
    to say about a shell script, and the deploy gate that these tests exist for
    runs on Linux where the first candidate always passes.
    """
    seen: set[str] = set()
    candidates = [shutil.which("bash"), *_EXTRA_CANDIDATES]
    for candidate in candidates:
        if not candidate:
            continue
        resolved = str(Path(candidate))
        key = resolved.casefold()
        if key in seen or not Path(resolved).exists():
            continue
        seen.add(key)
        if _inherits_environment(resolved):
            return resolved
    return None


SKIP_REASON = (
    "no bash on this host passes its environment to the child; on Windows this "
    "usually means PATH resolves bash to the WSL launcher in System32, which "
    "does not carry env= into the Linux side. The Linux deploy gate is unaffected."
)
