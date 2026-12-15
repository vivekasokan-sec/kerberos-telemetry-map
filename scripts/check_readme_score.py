"""Fail when the evaluate output is missing from VALIDATION.md."""

from __future__ import annotations

import sys
from pathlib import Path


def main() -> int:
    score = Path(sys.argv[1]).read_text(encoding="utf-8").rstrip("\n")
    validation = Path(sys.argv[2]).read_text(encoding="utf-8")
    if score not in validation:
        print("VALIDATION.md does not contain the evaluate output", file=sys.stderr)
        return 1
    print("VALIDATION.md score matches evaluate output")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
