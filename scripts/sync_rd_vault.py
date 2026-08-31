from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SOURCE = REPO_ROOT / "docs" / "rd_ia"
DEFAULT_DEST = REPO_ROOT.parent / "rd_ia"
DEFAULT_RAG_AGENT = REPO_ROOT.parent / "rag_agent.py"


def sync_vault(source: Path, dest: Path) -> dict[str, int]:
    """Copy versioned Markdown docs into the live local Obsidian vault."""
    if not source.exists():
        raise FileNotFoundError(f"Source vault not found: {source}")

    stats = {"scanned": 0, "created": 0, "updated": 0, "unchanged": 0}
    for src_path in sorted(source.rglob("*.md")):
        rel_path = src_path.relative_to(source)
        dst_path = dest / rel_path
        stats["scanned"] += 1
        if not dst_path.exists():
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_path, dst_path)
            stats["created"] += 1
            continue

        if src_path.read_bytes() != dst_path.read_bytes():
            shutil.copy2(src_path, dst_path)
            stats["updated"] += 1
            continue

        stats["unchanged"] += 1
    return stats


def run_rag_index(vault: Path, rag_agent: Path) -> None:
    if not rag_agent.exists():
        raise FileNotFoundError(f"rag_agent.py not found: {rag_agent}")
    subprocess.run(
        [sys.executable, str(rag_agent), "--index", "--vault", str(vault)],
        check=True,
        cwd=str(rag_agent.parent),
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Sync AISecLab/docs/rd_ia into the live local rd_ia vault."
    )
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--dest", type=Path, default=DEFAULT_DEST)
    parser.add_argument(
        "--index",
        action="store_true",
        help="Run the root rag_agent.py incremental index after sync.",
    )
    parser.add_argument("--rag-agent", type=Path, default=DEFAULT_RAG_AGENT)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    stats = sync_vault(args.source, args.dest)
    print(
        "Vault sync complete: "
        f"scanned={stats['scanned']} "
        f"created={stats['created']} "
        f"updated={stats['updated']} "
        f"unchanged={stats['unchanged']}"
    )
    if args.index:
        run_rag_index(args.dest, args.rag_agent)
        print(f"RAG index refreshed for {args.dest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
