"""The release gate: what the paper says is withheld must not be in the tree.

Appendix B publishes a release decision per field. Two of its rows are the ones
a source tree leaks by accident: the laboratory's ingress address, administrative
port and administrative subnet, and absolute paths on the recording host.
Publishing a tree that carries them would make a published table false, which is
a worse failure than an ugly commit: the paper offers that table as auditable.

The gate reads release/manifest.py, which declares the public surface as a
ratchet. It is green on the day it lands because the surface starts at the areas
that already pass; each release lot cleans one more area and moves it in.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT))

from release import manifest  # noqa: E402


def _read(path: str) -> str:
    return (_ROOT / path).read_text(encoding="utf-8", errors="ignore")


def _parents(path: str) -> list[str]:
    parts = path.split("/")
    return ["/".join(parts[:i]) for i in range(1, len(parts))]


def _tracked_or_skip() -> list[str]:
    """The tracked file list, or a stated skip where git cannot produce one.

    The pre-deploy gate on the recording host builds its candidate worktree as
    root and then drops privileges, so git refuses the repository as dubiously
    owned and exits 128. That environment packages no release, so the checks
    have nothing to guard there and say so rather than failing.

    The escape is bounded: on the machine that does package the release, marked
    by the untracked literals file, a git failure is a failure. A guard that can
    go quiet everywhere is a guard that is quiet where it matters.
    """
    try:
        return manifest.tracked_files()
    except manifest.GitUnavailable as exc:
        if manifest.is_release_host():
            pytest.fail(
                "this machine packages the release, so the gate must be armed, "
                f"and git could not list the tree: {exc}"
            )
        pytest.skip(f"git cannot list the tree here, so no release is built from it: {exc}")


def _surface_or_skip() -> list[str]:
    """The readable files of the public surface, under the same escape."""
    tracked = _tracked_or_skip()
    return [
        f for f in tracked
        if manifest.in_surface(f)
        and Path(f).suffix.lower() not in manifest._BINARY_SUFFIXES
    ]


def test_the_manifest_has_no_dead_entry():
    """A glob that matches nothing is a rule that guards nothing."""
    tracked = _tracked_or_skip()
    dead = [
        pattern for pattern in manifest.PUBLIC_SURFACE
        if not any(manifest._matches(f, pattern) for f in tracked)
    ]
    assert not dead, f"PUBLIC_SURFACE entries match no tracked file: {dead}"

    dead_pending = [
        pattern for pattern in manifest.PENDING
        if not any(manifest._matches(f, pattern) for f in tracked)
    ]
    assert not dead_pending, f"PENDING entries match no tracked file: {dead_pending}"

    for name in ("EXCLUDED_GLOBS", "INTERNAL_ONLY_GLOBS"):
        dead = [
            pattern for pattern in getattr(manifest, name)
            if not any(manifest._matches(f, pattern) for f in tracked)
        ]
        assert not dead, f"{name} entries match no tracked file: {dead}"


def test_nothing_is_both_published_and_pending():
    """An area is either clean or it is not; it cannot be declared both."""
    both = [p for p in manifest.PENDING if manifest.in_surface(p)]
    assert not both, (
        "these paths are in PUBLIC_SURFACE and still listed as PENDING, so one "
        f"of the two is stale: {both}"
    )


def test_the_public_surface_carries_no_unexplained_address():
    """Every public address in the release names a third party on purpose.

    The check is structural rather than a search for the laboratory's own
    address, because a test that searched for it would have to contain it.
    A new public address fails until somebody writes down why it is there.
    """
    offenders = []
    for path in _surface_or_skip():
        # The file that declares which addresses are allowed necessarily
        # contains those addresses. It is exempt from this check alone: the
        # exact-literal pass below still reads it, so the laboratory's own
        # identifiers can never hide there.
        if path == "release/manifest.py":
            continue
        found = manifest.unexplained_addresses(_read(path), path)
        if found:
            offenders.append(f"{path}: {found}")
    assert not offenders, (
        "unexplained public address in the release surface. Either it is the "
        "laboratory's own, which appendix B withholds, or it is a third party "
        "that belongs in ALLOWED_PUBLIC_ADDRESSES with its reason: "
        + "; ".join(offenders)
    )


def test_the_public_surface_carries_no_recording_host_path():
    """Appendix B withholds absolute paths on the recording host."""
    offenders = []
    for path in _surface_or_skip():
        found = manifest.host_paths(_read(path))
        if found:
            offenders.append(f"{path}: {found}")
    assert not offenders, (
        "absolute path on a recording host inside the release surface; "
        "appendix B withholds these because they disclose the layout of the "
        "server rather than anything about an actor: " + "; ".join(offenders)
    )


def test_the_public_surface_hides_the_laboratory_identifiers():
    """The exact-literal pass, armed only where the literals exist.

    A public clone has no laboratory to protect and no copy of the list, so the
    check skips there with its reason stated. On the maintainer's machine the
    untracked release/withheld.local.txt arms it, and the packaging step refuses
    to run without it.
    """
    literals = set(manifest.local_withheld_literals() or [])
    # deploy/ is excluded from the release and is where these values are
    # functional, so it can be read as a source without any of them entering the
    # surface. That arms this pass wherever a complete clone exists rather than
    # on one machine only, which is what the first version got wrong.
    literals.update(manifest.derived_withheld_literals() or [])
    if not literals:
        pytest.skip(
            "neither release/withheld.local.txt nor deploy/ is present, so the "
            "exact-literal pass has nothing to look for; see release/README.md. "
            "The structural checks above run either way."
        )
    offenders = []
    for path in _surface_or_skip():
        hits = manifest.withheld_hits(_read(path), literals)
        if hits:
            offenders.append(f"{path}: {len(hits)} withheld literal(s)")
    assert not offenders, (
        "a withheld laboratory identifier is inside the release surface: "
        + "; ".join(offenders)
    )


def test_every_artifact_the_paper_cites_is_published_or_pending():
    """The paper may not send a reader to a file the release drops.

    Chapters cite repository paths through \\artifact{...}. Each one that exists
    in the tree has to be in the public surface, or declared PENDING with the
    lot that will clean it. A citation that is neither is a promise the release
    breaks.
    """
    cited: set[str] = set()
    for tex in sorted((_ROOT / "paper").rglob("*.tex")):
        if "build" in tex.parts:
            continue
        body = tex.read_text(encoding="utf-8", errors="ignore")
        for raw in re.findall(r"\\artifact\{([^}]*)\}", body):
            path = raw.replace("\\_", "_").replace("\\\\", "").strip()
            if path.endswith("/"):
                path = path[:-1]
            cited.add(path)

    # A release publishes tracked files, so an untracked path is out of scope
    # whatever a chapter says about it. The honeypot's rotating logs are the
    # case: their listing caption already says they are local files and declines
    # to quote their record counts for that reason.
    tracked = set(_tracked_or_skip())
    tracked_dirs = {parent for f in tracked for parent in _parents(f)}

    missing = []
    for path in sorted(cited):
        if path not in tracked and path not in tracked_dirs:
            continue
        if manifest.in_surface(path) or manifest.is_pending(path):
            continue
        # The white paper is published on Zenodo, not here, so its own build
        # machinery is deliberately out of the tree. A chapter that points at
        # paper/generated/ or a paper generator points at the Zenodo record,
        # not at a file this release promised the reader and then dropped.
        if manifest.is_paper_machinery(path):
            continue
        missing.append(path)
    assert not missing, (
        "the paper cites these tracked paths and the release neither publishes "
        "them nor declares them pending: " + ", ".join(missing)
    )


def test_the_prespecification_record_is_current():
    """The release's stand-in for the commit history may not go stale.

    Chapter 1 offers the working repository as the evidence that the four
    questions were fixed before the measurements. The release is a snapshot and
    carries no commit dates, so docs/results/PRESPECIFICATION.md carries them
    instead. A record that drifts from the repository it attests to is worse
    than no record: it would state a digest for a document that has moved.
    """
    script = _ROOT / "scripts" / "emit_prespecification_record.py"
    record = _ROOT / "docs" / "results" / "PRESPECIFICATION.md"
    assert script.exists(), "the generator is gone but the record is still published"
    assert record.exists(), "the record is missing; run the generator"

    try:
        manifest.tracked_files()
    except manifest.GitUnavailable as exc:
        pytest.skip(f"git cannot read the history here, so the record cannot be checked: {exc}")

    import subprocess

    done = subprocess.run(
        [sys.executable, str(script), "--check"],
        cwd=_ROOT, capture_output=True, text=True,
    )
    assert done.returncode == 0, (
        "docs/results/PRESPECIFICATION.md no longer follows from the repository. "
        f"Re-run the generator and commit the result.\n{done.stdout}{done.stderr}"
    )


def test_a_withheld_value_is_found_at_the_end_of_a_sentence():
    r"""The boundary rule must not let a full stop hide a match.

    Written 2026-08-28, after the gate failed to catch a withheld address in
    release/manifest.py itself. Two causes had to meet. The trailing lookahead
    was `(?![\w.])`, which rejects any following full stop and so refuses a
    value written at the end of a sentence; and this module is the one file
    exempted from the structural address check, because it legitimately lists
    the third-party addresses it explains. The exact-literal pass was trusted to
    cover it, and the pass had a hole in exactly the shape of prose.

    The example that leaked was a comment illustrating the boundary rule with a
    real value. The rule's own defect hid its own example, which is the reason
    release/README.md says every example in that area is a description rather
    than a listing.

    The synthetic literal below is a documentation address, so the test states
    the property without carrying a secret.
    """
    literal = "203.0.113.42"
    assert manifest.withheld_hits(f"reachable at {literal}.", [literal]), (
        "a withheld value written at the end of a sentence is not detected; the "
        "trailing lookahead is rejecting the full stop that closes the sentence"
    )
    assert manifest.withheld_hits(f"see {literal}, then", [literal])
    assert manifest.withheld_hits(f"path {literal}/sub", [literal])
    # And the traps the rule exists for still hold.
    assert not manifest.withheld_hits(f"1{literal}", [literal])
    assert not manifest.withheld_hits(f"{literal}0", [literal])
    assert not manifest.withheld_hits(f"{literal}.7", [literal]), (
        "a longer address containing this one must not answer for it"
    )


def test_the_exact_pass_is_not_exempt_where_the_structural_one_is():
    """release/manifest.py is skipped by one check, so the other must cover it.

    The structural address check cannot read this module: it declares the
    allowed third-party addresses, so every one of them would be reported. That
    exemption is correct and it is also the hole a leak fell through, so the
    property worth pinning is the one that closes it: the exact-literal pass
    reads this file like any other.
    """
    source = (_ROOT / "release" / "manifest.py").read_text(encoding="utf-8")
    literals = set(manifest.local_withheld_literals() or [])
    literals.update(manifest.derived_withheld_literals() or [])
    if not literals:
        pytest.skip("no withheld literals on this host, so the pass is unarmed")
    assert not manifest.withheld_hits(source, literals), (
        "release/manifest.py carries a withheld value. It is the file that "
        "defines the public surface, and it is exempt from the structural "
        "address check, so it must stay clean under the exact pass."
    )


def test_the_governance_record_is_not_in_the_public_surface():
    """The honest internal record is exactly the one not to publish.

    LEGAL_AND_DATA_GOVERNANCE.md documents the legitimate-interest assessment,
    and its value is that it hides nothing: it names the six-hourly off-host
    copy of the database, the tables with no retention rule, the absent erasure
    path, the absence of encryption at rest, and the plain-HTTP administrative
    interface. Collected in one file that is a map of where to push.

    It is withheld today only because the manifest is an allowlist and nobody
    declared it, which is the right outcome reached without a decision. This
    pins the decision. If a public governance statement is ever wanted, the
    short form in SECURITY.md is the one to extend; adding this file to the
    surface is not the way.
    """
    assert not manifest.in_surface("LEGAL_AND_DATA_GOVERNANCE.md"), (
        "LEGAL_AND_DATA_GOVERNANCE.md has entered the public surface. It maps "
        "the production host's weaknesses in one place. The public form is the "
        "personal-data section of SECURITY.md."
    )
