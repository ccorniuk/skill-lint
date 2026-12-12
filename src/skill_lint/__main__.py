"""Entry point for `python -m skill_lint`."""

from __future__ import annotations

import sys

from skill_lint.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
