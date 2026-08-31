"""Guard the hash-pinned lockfile against drift and integrity regressions.

The production and CI install path is `pip install --require-hashes -r
requirements.lock` (see deploy/deploy.sh and .github/workflows/deploy.yml).
This offline test keeps that lock honest so a broken lock fails here, in local
pytest, instead of on the VPS deploy gate where a fix costs a whole push cycle.

It checks that:
  * every direct dependency declared in requirements.txt is present in the lock,
    pinned to an exact version that still satisfies the requirements.txt range;
  * every locked package carries at least one sha256 hash;
  * the PyTorch CPU extra index is declared (torch's +cpu wheels live there);
  * torch stays on a +cpu build (the CUDA wheel would drag in ~4 GB of nvidia).
"""

import re
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

REPO_ROOT = Path(__file__).resolve().parent.parent
REQUIREMENTS_TXT = REPO_ROOT / "requirements.txt"
REQUIREMENTS_LOCK = REPO_ROOT / "requirements.lock"

PYTORCH_CPU_INDEX = "https://download.pytorch.org/whl/cpu"
# A resolved closure of this project is comfortably larger than this; the floor
# only guards against an empty or truncated lock slipping through.
MIN_LOCKED_PACKAGES = 50


def _direct_requirements() -> list[Requirement]:
    """Direct deps from requirements.txt (skip blanks, comments, -/-- options)."""
    reqs = []
    for raw in REQUIREMENTS_TXT.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        reqs.append(Requirement(line))
    return reqs


def _locked_packages() -> dict[str, dict]:
    """Parse the lock into {canonical_name: {"version": str, "hashes": int}}."""
    entry_re = re.compile(r"^(?P<name>[A-Za-z0-9._-]+)==(?P<version>[^\s\\]+)")
    packages: dict[str, dict] = {}
    current: str | None = None
    for raw in REQUIREMENTS_LOCK.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        match = entry_re.match(line)
        if match:
            current = canonicalize_name(match.group("name"))
            packages[current] = {"version": match.group("version"), "hashes": 0}
        elif current and line.startswith("--hash="):
            packages[current]["hashes"] += 1
    return packages


def test_lock_file_exists_and_is_populated():
    assert REQUIREMENTS_LOCK.is_file(), "requirements.lock is missing"
    packages = _locked_packages()
    assert len(packages) >= MIN_LOCKED_PACKAGES, (
        f"lock only has {len(packages)} packages; it looks truncated"
    )


def test_every_direct_dep_is_locked_and_in_range():
    locked = _locked_packages()
    problems = []
    for req in _direct_requirements():
        name = canonicalize_name(req.name)
        if name not in locked:
            problems.append(f"{req.name}: absent from requirements.lock")
            continue
        locked_version = locked[name]["version"]
        # Compare on the public version so a local build tag (e.g. torch's
        # +cpu) does not trip the >= range check.
        public = Version(locked_version).public
        if req.specifier and not req.specifier.contains(public, prereleases=True):
            problems.append(
                f"{req.name}: locked {locked_version} violates '{req.specifier}'"
            )
    assert not problems, "requirements.txt / requirements.lock drift:\n" + "\n".join(
        problems
    )


def test_every_locked_package_has_a_hash():
    unhashed = [
        f"{name}=={meta['version']}"
        for name, meta in _locked_packages().items()
        if meta["hashes"] == 0
    ]
    assert not unhashed, "locked packages missing a hash:\n" + "\n".join(unhashed)


def test_pytorch_cpu_index_is_declared():
    text = REQUIREMENTS_LOCK.read_text(encoding="utf-8")
    assert f"--extra-index-url {PYTORCH_CPU_INDEX}" in text, (
        "the PyTorch CPU extra index must stay declared so torch's +cpu hashes "
        "resolve under --require-hashes"
    )


def test_torch_stays_cpu_only():
    torch = _locked_packages().get("torch")
    assert torch is not None, "torch is not in the lock"
    assert torch["version"].endswith("+cpu"), (
        f"torch is locked to {torch['version']}; expected a +cpu build so the "
        "deploy does not pull ~4 GB of CUDA/nvidia wheels"
    )
