#!/usr/bin/env python3
"""Build the public release tree from release/manifest.py.

    python scripts/build_public_release.py --out ../aiseclab-public
    python scripts/build_public_release.py --out /tmp/x --draft   # PENDING allowed

The release is a cleaned snapshot rather than this repository's history, because
the laboratory's ingress address sits in twenty-eight of its commits. This script
is what turns the declared surface into that snapshot, and it re-checks its own
output: the gate runs against the source tree, and a packaging step that trusted
the gate would publish whatever it copied wrong.

Three refusals, each because the alternative has already cost this project a
cycle somewhere.

It refuses to run unarmed. Without release/withheld.local.txt the exact-literal
pass has nothing to look for, and a release built with that check quiet is a
release nobody checked.

It refuses while PENDING is not empty, unless --draft says so out loud. Every
entry there is a path the paper cites and the release does not carry, so
shipping with entries left is shipping a document whose citations do not
resolve.

It refuses to overwrite a directory it did not create, because the obvious
target for an output directory is a sibling checkout.
"""

from __future__ import annotations

import argparse
import re
import shutil
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from release import manifest  # noqa: E402

STAMP = ".aiseclab-public-release"


def _withheld_table() -> str:
    rows = [
        "| What | Why it is not here |",
        "|---|---|",
        "| The raw honeypot request log | every record carries a source address, a user agent, a query and a referer |",
        "| The source-address table behind the commodity tier | one row per real host that attacked the honeypot |",
        "| The enrichment cache | third-party reputation records about those same addresses |",
        "| The identity-correlation tables | a cluster identifier is an unsalted digest over its member addresses |",
        "| The laboratory's ingress address, administrative port and administrative subnet | publishing them publishes the attack surface of the instrument |",
        "| Absolute paths on the recording host | they disclose the layout of the server rather than anything about an actor |",
        "| `deploy/` | it is where the three identifiers above are functional |",
        "| The commit history | the ingress address appears in twenty-eight commits |",
    ]
    return "\n".join(rows)


def _dangling_links(out: Path, copied: list[str]) -> int:
    """Vault links that point at a document the release does not carry.

    The knowledge base is an interlinked vault and the release publishes a
    subset of it, so some links are inert here. They are counted rather than
    rewritten: rewriting would make the copy differ from the working tree, and
    the digests in docs/results/PRESPECIFICATION.md are taken on the tree. A
    release that is a byte-identical subset can be diffed against the source by
    anybody; one that has been touched up cannot.
    """
    present = {Path(rel).stem for rel in copied}
    dangling = set()
    for rel in copied:
        if not rel.endswith(".md"):
            continue
        text = (out / rel).read_text(encoding="utf-8", errors="ignore")
        for link in re.findall(r"\[\[([^\]|#]+)", text):
            target = link.strip().split("/")[-1]
            if target and target not in present:
                dangling.add(target)
    return len(dangling)


def _release_readme(files: int, draft: bool, dangling: int) -> str:
    draft_note = (
        "\n> **Draft.** The manifest still lists pending areas, so paths the "
        "paper cites may be missing from this tree.\n"
        if draft
        else ""
    )
    return f"""# AISecLab, public release
{draft_note}
This tree is a snapshot built from `release/manifest.py` in the working
repository, not a clone of it. {files} files.

Appendix B of the white paper publishes the release decision field by field, and
says of it that a claim that something was withheld is worth what the reason
behind it is worth. What follows is that table as it applies to this tree.

{_withheld_table()}

`docs/results/PRESPECIFICATION.md` carries the dated digests that stand in for
the commit history, and states plainly what they establish and what they do not.

Every file here is a byte-identical copy of the working tree, so the digests in
that record can be recomputed against these files and nothing has been touched
up on the way out. One consequence is visible in the knowledge base: it is an
interlinked vault and this is a subset of it, so {dangling} link targets point at
documents the release does not carry. They are left as they are rather than
rewritten, because rewriting is what would break the digests.
"""


def build(out: Path, draft: bool) -> int:
    if manifest.local_withheld_literals() is None:
        print(
            "refusing: release/withheld.local.txt is absent, so the exact-literal "
            "pass would be quiet. See release/README.md.",
            file=sys.stderr,
        )
        return 2
    if manifest.PENDING and not draft:
        print("refusing: the manifest still lists pending areas:", file=sys.stderr)
        for path, reason in sorted(manifest.PENDING.items()):
            print(f"  {path}: {reason}", file=sys.stderr)
        print("Pass --draft to build anyway.", file=sys.stderr)
        return 2

    if out.exists():
        if not (out / STAMP).exists():
            print(
                f"refusing: {out} exists and was not created by this script. "
                "Remove it yourself if that is what you meant.",
                file=sys.stderr,
            )
            return 2
        shutil.rmtree(out)
    out.mkdir(parents=True)
    (out / STAMP).write_text("built by scripts/build_public_release.py\n", encoding="utf-8")

    copied = []
    for rel in manifest.tracked_files():
        if not manifest.in_surface(rel):
            continue
        if Path(rel).name in manifest.EXCLUDED_NAMES:
            continue
        source = REPO_ROOT / rel
        if not source.exists():
            continue
        target = out / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        copied.append(rel)

    # Re-check the output rather than trust the gate that ran on the source.
    literals = set(manifest.local_withheld_literals() or [])
    literals.update(manifest.derived_withheld_literals() or [])
    problems = []
    for rel in copied:
        if Path(rel).suffix.lower() in manifest._BINARY_SUFFIXES:
            continue
        text = (out / rel).read_text(encoding="utf-8", errors="ignore")
        if rel != "release/manifest.py" and manifest.unexplained_addresses(text, rel):
            problems.append(f"{rel}: unexplained address")
        if manifest.host_paths(text):
            problems.append(f"{rel}: recording-host path")
        if manifest.withheld_hits(text, literals):
            problems.append(f"{rel}: withheld literal")
    if problems:
        print("refusing: the built tree does not pass its own checks:", file=sys.stderr)
        for problem in problems:
            print("  " + problem, file=sys.stderr)
        return 1

    (out / "PROVENANCE.md").write_text(
        _release_readme(len(copied), draft, _dangling_links(out, copied)),
        encoding="utf-8",
        newline="\n",
    )
    print(f"built {len(copied)} files into {out}")
    if draft:
        print("draft: pending areas were skipped, citations may not resolve")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path, help="output directory")
    parser.add_argument("--draft", action="store_true", help="build with PENDING areas outstanding")
    args = parser.parse_args()
    return build(args.out.resolve(), args.draft)


if __name__ == "__main__":
    sys.exit(main())
