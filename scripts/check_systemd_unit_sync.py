from __future__ import annotations

import argparse
import json
from pathlib import Path


def _normalize_unit_text(text: str) -> str:
    lines = [line.rstrip() for line in text.replace("\r\n", "\n").split("\n")]
    while lines and not lines[-1]:
        lines.pop()
    return "\n".join(lines) + ("\n" if lines else "")


def compare_unit_files(expected_path: Path, installed_path: Path) -> dict[str, object]:
    result: dict[str, object] = {
        "expected_path": str(expected_path),
        "installed_path": str(installed_path),
        "expected_exists": expected_path.exists(),
        "installed_exists": installed_path.exists(),
        "in_sync": False,
        "reason": "",
    }
    if not expected_path.exists():
        result["reason"] = "expected_missing"
        return result
    if not installed_path.exists():
        result["reason"] = "installed_missing"
        return result

    expected_text = _normalize_unit_text(expected_path.read_text(encoding="utf-8"))
    installed_text = _normalize_unit_text(installed_path.read_text(encoding="utf-8"))
    result["in_sync"] = expected_text == installed_text
    result["reason"] = "match" if result["in_sync"] else "content_differs"
    return result


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compare a repo systemd unit file with the installed host unit."
    )
    parser.add_argument("expected_path", type=Path)
    parser.add_argument("installed_path", type=Path)
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args()

    result = compare_unit_files(args.expected_path, args.installed_path)

    if args.as_json:
        print(json.dumps(result, ensure_ascii=True))
    else:
        print(
            f"{result['reason']}: expected={result['expected_path']} installed={result['installed_path']}"
        )

    if result["reason"] == "match":
        return 0
    if result["reason"] == "content_differs":
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
