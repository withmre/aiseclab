#!/usr/bin/env python3
"""Freeze a measurement into a dated, tracked artifact with its provenance.

Every number this project publishes currently lives in a gitignored mutable
file on one VPS. `data/*.json` is ignored wholesale, so a calibration report or
a KPI run is overwritten by the next one and nothing records which code
produced it. The local and production copies have already diverged silently:
one said active threshold 70.0 and AUC 0.919, the other 13.0 and AUC 1.0, with
no way to tell which was authoritative.

This writes `results/<utc-date>_<name>_<commit>.json`, tracked in git, holding
the payload plus a manifest: the git commit of the code that produced it, the
input files with their sizes and SHA-256, and the active threshold at run time.
An artifact that cannot say what produced it is a claim, not a result.

Usage:
    python -m scripts.publish_result --name calibration --payload data/calibration_report.json
    python -m scripts.publish_result --name rag_retrieval \\
        --payload data/rag_retrieval_report.json --input docs/rd_ia/09_SOC_Playbooks
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from defensestack.build_info import BUILD_INFO  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = REPO_ROOT / "results"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _describe_input(path: Path) -> dict[str, Any]:
    """Content hash for a file, aggregate for a directory.

    A directory is hashed over the sorted (relative path, sha256) pairs of its
    files, so the digest changes when a document is added, removed or edited.
    The corpus is an input to a retrieval measurement exactly as much as the
    code is, and a recall figure whose corpus is unrecorded cannot be rerun.
    """
    # Resolve first: a caller passing a relative path (the normal case from a
    # shell) would otherwise fail relative_to against the absolute repo root.
    path = path.resolve()
    try:
        label = str(path.relative_to(REPO_ROOT)).replace("\\", "/")
    except ValueError:
        label = str(path)
    if path.is_file():
        return {"path": label, "kind": "file",
                "bytes": path.stat().st_size, "sha256": _sha256(path)}
    if path.is_dir():
        entries = []
        total = 0
        for child in sorted(p for p in path.rglob("*") if p.is_file()):
            entries.append(f"{child.relative_to(path)}:{_sha256(child)}")
            total += child.stat().st_size
        digest = hashlib.sha256("\n".join(entries).encode("utf-8")).hexdigest()
        return {"path": label, "kind": "directory",
                "files": len(entries), "bytes": total, "sha256": digest}
    return {"path": label, "kind": "missing"}


def _active_threshold() -> float | None:
    try:
        from defensestack.calibration_source import read_active_threshold
        return read_active_threshold()
    except Exception:
        return None


def publish(
    name: str,
    payload: dict[str, Any],
    inputs: list[Path] | None = None,
    results_dir: Path | None = None,
    now: datetime | None = None,
) -> Path:
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%d")
    commit = BUILD_INFO.get("commit", "unknown")
    target_dir = results_dir or RESULTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    out = target_dir / f"{stamp}_{name}_{commit}.json"

    document = {
        "manifest": {
            "name": name,
            "generated_at": (now or datetime.now(timezone.utc)).isoformat(),
            "git_commit": commit,
            "git_branch": BUILD_INFO.get("branch"),
            "git_committed_at": BUILD_INFO.get("committed_at"),
            "active_threshold": _active_threshold(),
            "inputs": [_describe_input(p) for p in (inputs or [])],
        },
        "result": payload,
    }
    # Never clobber. An artifact is immutable by definition: re-running on the
    # same day and commit means the inputs changed, and both runs are evidence.
    if out.exists():
        suffix = 2
        while (candidate := target_dir / f"{stamp}_{name}_{commit}.{suffix}.json").exists():
            suffix += 1
        out = candidate
    out.write_text(json.dumps(document, indent=2, ensure_ascii=False), encoding="utf-8")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", required=True, help="short artifact name, e.g. calibration")
    parser.add_argument("--payload", required=True, type=Path, help="JSON file to freeze")
    parser.add_argument("--input", action="append", type=Path, default=[],
                        help="file or directory that fed the measurement (repeatable)")
    parser.add_argument("--out-dir", type=Path, default=None)
    args = parser.parse_args(argv)

    if not args.payload.exists():
        print(f"payload not found: {args.payload}", file=sys.stderr)
        return 1
    try:
        payload = json.loads(args.payload.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"payload is not valid JSON: {exc}", file=sys.stderr)
        return 1

    out = publish(args.name, payload, inputs=list(args.input), results_dir=args.out_dir)
    print(f"wrote {out.relative_to(REPO_ROOT) if out.is_relative_to(REPO_ROOT) else out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
